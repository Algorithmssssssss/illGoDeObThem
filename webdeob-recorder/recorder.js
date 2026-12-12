import { jsonMediaType, jsonPreview, maskedHeaders, maxJsonBytes } from "./details.js";
import { browserSources, sourceLimit } from "./sources.js";
import { requestMetadata, sourceUrl } from "./network.js";

const dashboardOrigins = new Set(["http://localhost:8080", "http://127.0.0.1:8080"]);
const maxRequests = 1000;
const interactiveLimit = 10 * 60 * 1000;
let active = false;
let interactiveSession = null;

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.frameId !== 0 || !dashboardOrigins.has(sender.origin) || !sender.tab?.id) return;
  if (message?.action === "stop" || message?.action === "release") {
    const session = interactiveSession;
    if (!session || session.id !== message.sessionId || session.owner !== sender.tab.id) {
      reply({ unavailable: true });
      return;
    }
    if (message.action === "release") {
      clearTimeout(session.expiry);
      interactiveSession = null;
      reply({ released: true });
      return;
    }
    session.stop();
    session.result.then(reply);
    return true;
  }

  if (message?.action !== "record" && message?.action !== "start") return;
  if (active || interactiveSession) {
    reply({ error: "Finish the recording in its original dashboard tab first." });
    return;
  }
  active = true;
  if (message.action === "record") {
    recordPage(message.url).then(reply, error => reply({ error: error.message })).finally(() => { active = false; });
    return true;
  }

  const session = { id: crypto.randomUUID(), owner: sender.tab.id };
  interactiveSession = session;
  session.result = recordPage(message.url, stop => {
    session.stop = stop;
    reply({ sessionId: session.id });
  }).catch(error => {
    if (!session.stop) {
      interactiveSession = null;
      reply({ error: error.message });
    }
    return { error: error.message };
  }).finally(() => {
    active = false;
    if (interactiveSession === session) {
      session.expiry = setTimeout(() => {
        if (interactiveSession === session) interactiveSession = null;
      }, 5 * 60 * 1000);
    }
  });
  return true;
});

async function recordPage(value, onReady) {
  const interactive = Boolean(onReady);
  const url = new URL(value);
  if (!sourceUrl(value) || url.username || url.password) throw new Error("Use an HTTP or HTTPS page URL.");
  const tab = await chrome.tabs.create({ url: "about:blank", active: interactive });
  const target = { tabId: tab.id };
  const requests = [];
  const sources = browserSources(target, url.origin);
  const pending = new Map();
  const recorded = new Map();
  const requestExtras = new Map();
  const responseExtras = new Map();
  const redirects = new Set();
  const responseSizes = new Map();
  const bodyReads = [];
  let previewCount = 0;
  let mainFrame;
  let attached = false;
  let truncated = false;
  let loaded = false;
  let pageTimer;
  let timeout;
  let stop;
  const finished = new Promise(resolve => { stop = resolve; });

  function networkEvent(source, event, data) {
    if (source.tabId !== tab.id) return;
    if (event === "Page.frameNavigated" && !data.frame.parentId) {
      const host = sourceUrl(data.frame.url);
      if (host && new URL(host).origin !== url.origin) {
        stop("Recording ended when the tab navigated to another origin.");
        return;
      }
      mainFrame = data.frame.id;
    }
    sources.event(event, data);
    if (event === "Network.requestWillBeSent") {
      const previous = pending.get(data.requestId);
      if (data.redirectResponse) {
        redirects.add(data.requestId);
        if (previous) {
          previous.status = data.redirectResponse.status;
          previous.details.response_headers = maskedHeaders(data.redirectResponse.headers);
        }
      }
      pending.delete(data.requestId);
      if (data.type === "Document" && data.frameId === mainFrame
          && new URL(data.request.url).origin !== url.origin) {
        stop("Recording ended when the tab navigated to another origin.");
        return;
      }
      const row = requestMetadata(data);
      if (!row) return;
      if (requests.length === maxRequests) {
        truncated = true;
        return;
      }
      requests.push(row);
      pending.set(data.requestId, row);
      recorded.set(data.requestId, row);
      responseSizes.delete(data.requestId);
      if (previewCount < 60 && jsonMediaType(row.details.request_headers["content-type"])) {
        const preview = jsonPreview(data.request.postData);
        if (preview) {
          row.details.request_json = preview;
          previewCount++;
        }
      }
    } else if (event === "Network.requestWillBeSentExtraInfo" || event === "Network.responseReceivedExtraInfo") {
      // ExtraInfo can arrive before or after its base event. Only join unique
      // request IDs so headers from redirects cannot attach to the wrong hop.
      const extras = event === "Network.requestWillBeSentExtraInfo" ? requestExtras : responseExtras;
      if (extras.size < 2000) {
        const headers = maskedHeaders(data.headers);
        if (event === "Network.requestWillBeSentExtraInfo"
            && data.associatedCookies?.some(item => item.blockedReasons.length === 0)) {
          headers.cookie = null;
        }
        extras.set(data.requestId, headers);
      }
    } else if (event === "Network.responseReceived") {
      const row = pending.get(data.requestId);
      if (row) {
        if (data.response.status >= 100 && data.response.status <= 599) row.status = data.response.status;
        row.details.response_headers = maskedHeaders(data.response.headers);
      }
    } else if (event === "Network.dataReceived" && pending.has(data.requestId)) {
      responseSizes.set(data.requestId, (responseSizes.get(data.requestId) ?? 0) + data.dataLength);
    } else if (event === "Network.loadingFinished" || event === "Network.loadingFailed") {
      const row = pending.get(data.requestId);
      const decodedSize = responseSizes.get(data.requestId);
      if (row && event === "Network.loadingFinished") {
        row.details.transferred_bytes = data.encodedDataLength;
        if (decodedSize !== undefined) row.details.response_body_bytes = decodedSize;
        if (previewCount < 60 && decodedSize > 0 && decodedSize <= maxJsonBytes
            && jsonMediaType(row.details.response_headers["content-type"])) {
          previewCount++;
          bodyReads.push(chrome.debugger.sendCommand(target, "Network.getResponseBody", {
            requestId: data.requestId,
          }).then(({ body, base64Encoded }) => {
            const preview = jsonPreview(body, base64Encoded);
            if (preview) row.details.response_json = preview;
          }).catch(() => {}));
        }
      }
      pending.delete(data.requestId);
      responseSizes.delete(data.requestId);
    } else if (!interactive && event === "Page.loadEventFired" && !loaded) {
      loaded = true;
      pageTimer = setTimeout(() => stop(), 6000);
    }
  }

  function detached(source) {
    if (source.tabId === tab.id) stop("The recording tab closed or Chrome disconnected the recorder.");
  }

  try {
    await chrome.debugger.attach(target, "1.3");
    attached = true;
    chrome.debugger.onEvent.addListener(networkEvent);
    chrome.debugger.onDetach.addListener(detached);
    await chrome.debugger.sendCommand(target, "Network.enable", {
      maxTotalBufferSize: 30 * 1024 * 1024,
      maxResourceBufferSize: sourceLimit,
      maxPostDataSize: maxJsonBytes,
    });
    await chrome.debugger.sendCommand(target, "Page.enable");
    await chrome.debugger.sendCommand(target, "Debugger.enable");
    const { frameTree } = await chrome.debugger.sendCommand(target, "Page.getFrameTree");
    mainFrame = frameTree.frame.id;
    timeout = setTimeout(() => stop(interactive ? "Recording reached its 10-minute limit." : undefined),
      interactive ? interactiveLimit : 18_000);
    await chrome.tabs.update(tab.id, { url: url.href });
    onReady?.(stop);
    const ended = await finished;
    if (ended && !interactive) throw new Error(ended);
    chrome.debugger.onEvent.removeListener(networkEvent);
    let bodyTimer;
    await Promise.race([Promise.allSettled(bodyReads), new Promise(resolve => {
      bodyTimer = setTimeout(resolve, 1200);
    })]);
    clearTimeout(bodyTimer);
    for (const [id, row] of recorded) {
      if (redirects.has(id)) continue;
      if (requestExtras.has(id)) Object.assign(row.details.request_headers, requestExtras.get(id));
      if (responseExtras.has(id)) Object.assign(row.details.response_headers, responseExtras.get(id));
      // Keep the persisted header counts bounded after combining event sources.
      row.details.request_headers = Object.fromEntries(Object.entries(row.details.request_headers).slice(0, 64));
      row.details.response_headers = Object.fromEntries(Object.entries(row.details.response_headers).slice(0, 64));
    }
    return { recording: { requests, truncated }, browserSources: await sources.finish(), notice: ended };
  } finally {
    clearTimeout(timeout);
    clearTimeout(pageTimer);
    chrome.debugger.onEvent.removeListener(networkEvent);
    chrome.debugger.onDetach.removeListener(detached);
    if (attached) await chrome.debugger.detach(target).catch(() => {});
    const current = await chrome.tabs.get(tab.id).catch(() => null);
    if (current && !interactive && !current.active) await chrome.tabs.remove(tab.id).catch(() => {});
  }
}
