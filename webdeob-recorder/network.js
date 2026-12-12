import { maskedHeaders, publicPath, queryCount } from "./details.js";

// Chrome CDP addresses are zero-based. Keep only metadata used by WebDeOb.
export function sourceUrl(value) {
  if (typeof value !== "string" || value.length > 8192) return null;
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol) ? url.origin + publicPath(url.pathname) : null;
  } catch {
    return null;
  }
}

function sourceLine(value) {
  return Number.isInteger(value) && value >= 0 && value < 10_000_000 ? value + 1 : null;
}

function locationOf(initiator) {
  let stack = initiator?.stack;
  for (let depth = 0; stack && depth < 15; depth++, stack = stack.parent) {
    for (const frame of stack.callFrames ?? []) {
      const script = sourceUrl(frame.url);
      if (script) return { script, line: sourceLine(frame.lineNumber) };
    }
  }
  const script = sourceUrl(initiator?.url);
  return { script, line: script ? sourceLine(initiator.lineNumber) : null };
}

const types = new Set(["fetch", "xhr", "eventsource", "ping", "preflight"]);

export function requestMetadata(event) {
  const type = event.type?.toLowerCase();
  const url = sourceUrl(event.request.url);
  if (!types.has(type) || !url || !/^[A-Za-z-]{1,24}$/.test(event.request.method)) return null;
  return {
    url, type, method: event.request.method.toUpperCase(),
    status: null,
    details: {
      request_headers: maskedHeaders(event.request.headers),
      response_headers: {},
      query_parameters: queryCount(event.request.url),
      has_request_body: typeof event.request.hasPostData === "boolean" ? event.request.hasPostData : null,
    },
    page: sourceUrl(event.documentURL), ...locationOf(event.initiator),
  };
}

export function observedAsset(value, origin, kind) {
  if (typeof value !== "string" || value.length > 4096) return null;
  try {
    const url = new URL(value);
    if (url.origin !== origin || url.username || url.password) return null;
    const suffix = kind === "script" ? /\.(?:m?js)$/i : /\.css$/i;
    if (!suffix.test(url.pathname)) return null;
    // Preserve hashed bundle filenames, but discard query parameters and
    // credential-shaped directory segments before reporting an asset.
    const directory = url.pathname.slice(0, url.pathname.lastIndexOf("/") + 1);
    if (publicPath(directory).includes("[masked]")) return null;
    return { kind, url: url.origin + url.pathname };
  } catch {
    return null;
  }
}
