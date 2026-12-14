const dashboardOrigins = new Set(["http://localhost:8080", "http://127.0.0.1:8080"]);

if (dashboardOrigins.has(location.origin)) {
  window.addEventListener("message", async event => {
    const message = event.data;
    if (event.source !== window || event.origin !== location.origin
        || message?.channel !== "webdeob-dashboard"
        || typeof message.id !== "string") return;

    let response;
    if (message.action === "probe") {
      response = { available: true, interactive: true };
    } else if (["record", "start", "stop", "release"].includes(message.action)) {
      try {
        response = await chrome.runtime.sendMessage({
          action: message.action, url: message.url, sessionId: message.sessionId,
        });
      } catch {
        response = { error: "The browser recorder disconnected." };
      }
    } else {
      return;
    }
    window.postMessage({ channel: "webdeob-recorder", id: message.id, ...response }, location.origin);
  });
}
