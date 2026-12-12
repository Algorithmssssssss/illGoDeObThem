interface JsonPreview {
  value: unknown;
}

export interface RuntimeDetails {
  request_headers: Record<string, string | null>;
  response_headers: Record<string, string | null>;
  query_parameters?: number | null;
  has_request_body?: boolean | null;
  request_body_bytes?: number | null;
  response_body_bytes?: number | null;
  transferred_bytes?: number | null;
  request_json?: JsonPreview | null;
  response_json?: JsonPreview | null;
}

export interface RuntimeRequest {
  url: string;
  destination?: string | null;
  details?: RuntimeDetails | null;
  method: string;
  status: number | null;
  type: string;
  page: string | null;
  script: string | null;
  line: number | null;
}

export interface RuntimeRecording {
  requests: RuntimeRequest[];
  truncated: boolean;
}

type HarObject = Record<string, unknown>;

function record(value: unknown): HarObject {
  return value && typeof value === "object" && !Array.isArray(value) ? value as HarObject : {};
}

function items(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

const safeMediaTypes = new Set([
  "application/json", "application/problem+json", "application/graphql+json",
  "application/x-www-form-urlencoded", "multipart/form-data", "application/octet-stream",
  "text/plain", "text/html", "text/event-stream", "application/xml", "text/xml",
]);

function maskedHeaders(value: unknown): Record<string, string | null> {
  const headers = new Map<string, string | null>();
  for (const raw of items(value)) {
    const entry = record(raw);
    if (typeof entry.name !== "string" || !/^[a-z0-9-]{1,64}$/i.test(entry.name)) continue;
    const name = entry.name.toLowerCase();
    const essence = typeof entry.value === "string" ? entry.value.split(";", 1)[0].trim().toLowerCase() : "";
    const safe = name === "content-type" && safeMediaTypes.has(essence)
      || name === "content-length" && /^\d{1,12}$/.test(essence);
    headers.set(name, safe ? essence : null);
    if (headers.size === 64) break;
  }
  return Object.fromEntries(headers);
}

function publicPath(path: string): string {
  const marker = /^(?:access[-_]?token|refresh[-_]?token|password|credentials?|api[-_]?key|secret|session[-_]?id|token)$/i;
  return path.split("/").map((part, index, parts) => {
    try {
      const segment = decodeURIComponent(part);
      const previous = decodeURIComponent(parts[index - 1] ?? "");
      return segment && (marker.test(previous) || /^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(segment)
        || segment.startsWith("eyJ") && /^[^.]+\.[^.]+\.[^.]+$/.test(segment)
        || /^[A-Za-z0-9_+=.%~-]{24,}$/.test(segment) && /\d/.test(segment)) ? "[masked]" : part;
    } catch {
      return part ? "[masked]" : "";
    }
  }).join("/");
}

function byteSize(size: unknown): number | null {
  return typeof size === "number" && Number.isSafeInteger(size) && size >= 0 ? size : null;
}

function safeUrl(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 8192) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    return `${url.origin}${publicPath(url.pathname)}`;
  } catch {
    return null;
  }
}

function initiatorLocation(initiator: HarObject) {
  let stack = record(initiator.stack);
  for (let depth = 0; depth < 15; depth++) {
    for (const candidate of items(stack.callFrames)) {
      const frame = record(candidate);
      const script = safeUrl(frame.url);
      if (script) return { script, line: sourceLine(frame.lineNumber) };
    }
    if (!stack.parent) break;
    stack = record(stack.parent);
  }
  const script = safeUrl(initiator.url);
  return { script, line: script ? sourceLine(initiator.lineNumber) : null };
}

function sourceLine(zeroBased: unknown): number | null {
  return typeof zeroBased === "number" && Number.isInteger(zeroBased) && zeroBased >= 0 && zeroBased < 10_000_000
    ? zeroBased + 1 : null;
}

const secretJsonKey = /password|passwd|passphrase|credential|token|cookie|secret|authorization|api[-_]?key|private[-_]?key|session[-_]?id/i;
const maxJsonBytes = 16 * 1024;

function jsonMediaType(value: unknown): boolean {
  return typeof value === "string" && /(?:\/|\+)json\s*(?:;|$)/i.test(value);
}

function jsonPreview(text: unknown, base64 = false): JsonPreview | undefined {
  if (typeof text !== "string" || text.length > maxJsonBytes) return undefined;
  try {
    const decoded = base64 ? new TextDecoder().decode(Uint8Array.from(atob(text), c => c.charCodeAt(0))) : text;
    if (new TextEncoder().encode(decoded).length > maxJsonBytes) return undefined;
    let remaining = 100;
    function mask(value: unknown, depth = 0): unknown {
      if (--remaining < 0 || depth > 6) return "[truncated]";
      if (value === null || typeof value === "boolean") return value;
      if (Array.isArray(value)) return value.slice(0, 24).map(item => mask(item, depth + 1));
      if (typeof value !== "object") return "[masked]";
      return Object.fromEntries(Object.entries(value).slice(0, 24).map(([key, item], index) => {
        const safe = /^[A-Za-z_][A-Za-z0-9_.-]{0,39}$/.test(key) && !/\d{5,}/.test(key);
        return [safe ? key : `[masked key ${index + 1}]`, safe && !secretJsonKey.test(key)
          ? mask(item, depth + 1) : "[masked]"];
      }));
    }
    return { value: mask(JSON.parse(decoded)) };
  } catch {
    return undefined;
  }
}

export async function readRuntimeHar(file: File): Promise<RuntimeRecording> {
  if (file.size > 25 * 1024 * 1024) throw new Error("Use a HAR file smaller than 25 MiB.");
  let log: HarObject;
  try {
    log = record(record(JSON.parse(await file.text())).log);
  } catch {
    throw new Error("This file is not a valid HAR recording.");
  }
  if (!Array.isArray(log.entries)) throw new Error("The HAR file has no network log.");
  const entries = log.entries.map(record);
  const pages = new Map<string, string>();
  for (const raw of items(log.pages)) {
    const page = record(raw);
    const url = safeUrl(page.title);
    if (typeof page.id === "string" && url) pages.set(page.id, url);
  }
  // Some exporters use a descriptive page title. Recover the URL from a
  // document entry linked to that page before looking at its API requests.
  for (const entry of entries) {
    if (entry._resourceType !== "document" || typeof entry.pageref !== "string" || pages.has(entry.pageref)) continue;
    const url = safeUrl(record(entry.request).url);
    if (url) pages.set(entry.pageref, url);
  }

  const requests: RuntimeRequest[] = [];
  let previews = 0;
  for (const entry of entries) {
    const request = record(entry.request);
    const response = record(entry.response);
    const initiator = record(entry._initiator);
    const kind = typeof entry._resourceType === "string" ? entry._resourceType.toLowerCase() : "";
    const responseType = record(response.content).mimeType;
    const apiResponse = initiator.type === "script" && typeof responseType === "string" && /(?:\/|\+)json\b/i.test(responseType);
    if (!["fetch", "xhr", "eventsource", "ping", "preflight"].includes(kind)
        && !((!kind || kind === "other") && apiResponse)) continue;
    const url = safeUrl(request.url);
    if (typeof request.url !== "string" || !url || typeof request.method !== "string" || !/^[A-Za-z-]{1,24}$/.test(request.method)) continue;
    const referrer = items(request.headers).map(record).find(header =>
      typeof header.name === "string" && header.name.toLowerCase() === "referer",
    );
    const page = safeUrl(entry._documentURL)
      ?? (typeof entry.pageref === "string" ? pages.get(entry.pageref) : undefined)
      ?? safeUrl(referrer?.value);
    const status = typeof response.status === "number" && Number.isInteger(response.status)
      && response.status >= 100 && response.status <= 599 ? response.status : null;
    if (requests.length >= 1000) return { requests, truncated: true };
    const postData = record(request.postData);
    const content = record(response.content);
    const requestJson = previews < 60 && jsonMediaType(postData.mimeType)
      ? jsonPreview(postData.text) : undefined;
    if (requestJson) previews++;
    const responseJson = previews < 60 && jsonMediaType(content.mimeType)
      ? jsonPreview(content.text, content.encoding === "base64") : undefined;
    if (responseJson) previews++;
    requests.push({
      url, method: request.method.toUpperCase(), status, page, ...initiatorLocation(initiator),
      type: kind && kind !== "other" ? kind : "script",
      details: {
        request_headers: maskedHeaders(request.headers),
        response_headers: maskedHeaders(response.headers),
        query_parameters: Math.min(1000, [...new URL(request.url).searchParams].length),
        has_request_body: request.postData ? true : byteSize(request.bodySize) === null ? null : Number(request.bodySize) > 0,
        request_body_bytes: byteSize(request.bodySize),
        response_body_bytes: byteSize(response.bodySize),
        transferred_bytes: byteSize(entry._transferSize),
        request_json: requestJson,
        response_json: responseJson,
      },
    });
  }
  return { requests, truncated: false };
}

function recorderMessage<T>(
  action: "probe" | "record" | "start" | "stop" | "release",
  payload?: { url?: string; sessionId?: string },
): Promise<T | null> {
  const id = crypto.randomUUID();
  return new Promise(resolve => {
    function finish(result: T | null) {
      clearTimeout(timer);
      window.removeEventListener("message", receive);
      resolve(result);
    }
    function receive(event: MessageEvent) {
      if (event.source === window && event.origin === location.origin
          && event.data?.channel === "webdeob-recorder" && event.data?.id === id) {
        finish(event.data as T);
      }
    }
    const timer = setTimeout(() => finish(null), action === "probe" ? 600 : 25000);
    window.addEventListener("message", receive);
    window.postMessage({ channel: "webdeob-dashboard", id, action, ...payload }, location.origin);
  });
}

export async function recorderCapabilities() {
  return recorderMessage<{ available?: boolean; interactive?: boolean }>("probe");
}

interface ObservedSource {
  url: string;
  kind: "script" | "style";
}

interface BrowserSnapshot {
  files: { url: string; kind: string; content_type: string; body: string; base64: boolean }[];
  truncated: boolean;
  skipped: number;
}

export interface RecordedPage {
  recording: RuntimeRecording;
  sources?: ObservedSource[];
  browserSources?: BrowserSnapshot;
  notice?: string;
}

type RecorderResult = Partial<RecordedPage> & { error?: string; unavailable?: boolean };

export async function recordRuntimePage(url: string): Promise<RecordedPage> {
  const result = await recorderMessage<RecorderResult>("record", { url });
  if (!result?.recording) throw new Error(result?.error ?? "The Chrome recorder did not respond.");
  return { ...result, recording: result.recording };
}

export async function startInteractiveRecording(url: string) {
  const result = await recorderMessage<{ sessionId?: string; error?: string }>("start", { url });
  if (!result?.sessionId) throw new Error(result?.error ?? "Reload the Chrome recorder extension to use Start recording.");
  return result.sessionId;
}

export async function stopInteractiveRecording(sessionId: string): Promise<RecordedPage | null> {
  const result = await recorderMessage<RecorderResult>("stop", { sessionId });
  if (result?.unavailable) return null;
  if (!result?.recording) throw new Error(result?.error ?? "The Chrome recorder did not respond. Try Stop recording again.");
  return { ...result, recording: result.recording };
}

export function releaseInteractiveRecording(sessionId: string) {
  void recorderMessage("release", { sessionId });
}
