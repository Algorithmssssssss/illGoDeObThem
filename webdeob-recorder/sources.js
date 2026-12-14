// Retain files that Chrome loaded for the page. API fetches/XHRs are handled
// separately and never enter the source archive.
const kinds = new Map([
  ["Document", "page"], ["Script", "script"], ["Stylesheet", "style"],
  ["Image", "asset"], ["Font", "asset"], ["Media", "asset"], ["Manifest", "asset"],
]);

export const sourceLimit = 8 * 1024 * 1024;
const totalLimit = 24 * 1024 * 1024;

function resource(data, pageOrigin) {
  const { response } = data;
  if (![200, 304].includes(response.status)) return null;
  try {
    const url = new URL(response.url);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
    let kind = kinds.get(data.type);
    const mime = (response.mimeType || "").toLowerCase();
    if (!kind && data.type === "Other" && url.pathname.endsWith(".map")
        && ["application/json", "text/json", "text/plain"].includes(mime)) kind = "map";
    if (!kind || (kind === "page" && url.origin !== pageOrigin)) return null;
    return { url: url.origin + url.pathname, kind, content_type: mime };
  } catch {
    return null;
  }
}

export function browserSources(target, origin) {
  const pending = new Map();
  const files = new Map();
  const jobs = [];
  let bytes = 0;
  let skipped = 0;
  let truncated = false;

  function read(info, command, params, decode) {
    if (jobs.length >= 240) {
      truncated = true;
      return;
    }
    jobs.push(chrome.debugger.sendCommand(target, command, params).then(result => {
      if (files.has(info.url)) return;
      const { body, base64 } = decode(result);
      if (typeof body !== "string") {
        skipped++;
        return;
      }
      const size = base64
        ? Math.floor(body.length * 3 / 4) - (body.endsWith("==") ? 2 : body.endsWith("=") ? 1 : 0)
        : new TextEncoder().encode(body).length;
      if (size > sourceLimit || bytes + size > totalLimit || files.size >= 180) {
        truncated = true;
        return;
      }
      bytes += size;
      files.set(info.url, { ...info, body, base64 });
    }).catch(() => { skipped++; }));
  }

  function event(method, data) {
    if (method === "Network.responseReceived") {
      const info = resource(data, origin);
      if (info) pending.set(data.requestId, { info, size: 0 });
    } else if (method === "Network.dataReceived") {
      const item = pending.get(data.requestId);
      if (item) item.size += data.dataLength;
    } else if (method === "Network.loadingFinished" || method === "Network.loadingFailed") {
      const item = pending.get(data.requestId);
      if (!item) return;
      pending.delete(data.requestId);
      if (method === "Network.loadingFailed") {
        skipped++;
      } else if (item.size > sourceLimit) {
        truncated = true;
      } else {
        read(item.info, "Network.getResponseBody", { requestId: data.requestId },
          result => ({ body: result.body, base64: result.base64Encoded === true }));
      }
    } else if (method === "Debugger.scriptParsed" && !data.isLiveEdit && !data.hasSourceURL) {
      // Network bodies give the original files. Chrome can also provide a
      // script's text when the response was served from a cache.
      const info = resource({type: "Script", response: { status: 200, url: data.url, mimeType: "text/javascript" }}, origin);
      if (!info || !/\.(?:m?js|cjs)$/i.test(new URL(info.url).pathname) || data.length > sourceLimit
          || data.startLine || data.startColumn) return;
      read(info, "Debugger.getScriptSource", { scriptId: data.scriptId }, result => ({ body: result.scriptSource, base64: false }));
    }
  }

  async function finish() {
    let timer;
    await Promise.race([Promise.allSettled(jobs), new Promise(resolve => {
      timer = setTimeout(resolve, 1500);
    })]);
    clearTimeout(timer);
    return { files: [...files.values()], truncated, skipped: Math.min(100000, skipped + pending.size) };
  }

  return { event, finish };
}
