import { useEffect, useMemo, useRef, useState } from "react";
import {
  clearSavedLogs, countLines, foregroundFromLog, matchApp, readConsoleHistory, saveDetectedApp, saveLogBatch, sliceLines,
  type ConsoleHistory, type DetectedApp, type ForegroundApp,
} from "../iphoneLogHistory";

const BASE = "http://localhost:5577/iphone-logs";
const PAGE_LINES = 2000;
const ISSUE_PATTERN = /\b(error|fault|fatal|crash(?:ed)?|exception|abort(?:ed)?|sigabrt|sigsegv|jetsam|watchdog|terminated|termination|denied)\b/i;
const EMPTY_HISTORY = { batches: [], apps: [] };

type Device = { id: string; name: string };
type Report = { name: string; text: string; truncated: boolean };
type StreamEvent = { type: string; text: string };

async function request(path: string, body?: object, signal?: AbortSignal) {
  const response = await fetch(`${BASE}/${path}`, {
    ...(body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}),
    signal,
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.error || `Host bridge returned ${response.status}`);
  }
  return response;
}

function message(error: unknown) {
  return error instanceof TypeError
    ? "Can't reach the host bridge. Start ./run-host-services.sh 2 on your Mac, then refresh."
    : error instanceof Error ? error.message : String(error);
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = name;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function IPhoneLogsPage({ displayed }: { displayed: boolean }) {
  const [devices, setDevices] = useState<Device[]>([]);
  const [deviceId, setDeviceId] = useState("");
  const [history, setHistory] = useState<ConsoleHistory>({});
  const historyRef = useRef<ConsoleHistory>({});
  const [historyReady, setHistoryReady] = useState(false);
  const [storageError, setStorageError] = useState("");
  const [scope, setScope] = useState("auto");
  const [filter, setFilter] = useState("");
  const [issuesOnly, setIssuesOnly] = useState(false);
  const [follow, setFollow] = useState(true);
  const [pageEnd, setPageEnd] = useState<number | null>(null);
  const [status, setStatus] = useState("Idle");
  const [detectionStatus, setDetectionStatus] = useState("");
  const [active, setActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [reports, setReports] = useState<Report[]>([]);
  const [selectedReport, setSelectedReport] = useState<Report | null>(null);
  const [processes, setProcesses] = useState<string | null>(null);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const capture = useRef<AbortController | null>(null);
  const output = useRef<HTMLDivElement>(null);
  const pending = useRef<string[]>([]);
  const remainder = useRef("");
  const flushTimer = useRef<ReturnType<typeof setInterval> | null>(null);
  const { batches, apps } = history[deviceId] ?? EMPTY_HISTORY;
  const retainedCount = countLines(batches);
  const selectedApp = scope === "auto" ? apps[0] : apps.find(app => app.identifier === scope);
  const connected = devices.some(device => device.id === deviceId);
  const crashName = selectedApp?.processName || selectedApp?.name || filter.trim();

  function storageFailed(err: unknown) {
    setStorageError(`Local history storage is unavailable: ${message(err)}. Logs remain in this open browser tab; export them before closing it.`);
  }

  function replaceHistory(id: string, next: ConsoleHistory[string]) {
    const updated = { ...historyRef.current, [id]: next };
    historyRef.current = updated;
    setHistory(updated);
  }

  function rememberApp(id: string, app: ForegroundApp) {
    const previous = historyRef.current[id] ?? EMPTY_HISTORY;
    const known = previous.apps.find(item => item.identifier === app.identifier);
    const merged: DetectedApp = {
      ...app,
      name: app.name === app.identifier && known ? known.name : app.name,
      processName: app.processName || known?.processName || "",
      lastSeen: Date.now(),
    };
    if (previous.apps[0]?.identifier === app.identifier && known?.pid === merged.pid &&
        known.name === merged.name && known.processName === merged.processName) return;
    replaceHistory(id, { ...previous, apps: [merged, ...previous.apps.filter(item => item.identifier !== app.identifier)] });
    void saveDetectedApp(id, merged).catch(storageFailed);
  }

  function flush(id: string) {
    const batch = pending.current;
    pending.current = [];
    if (!batch.length) return;
    const previous = historyRef.current[id] ?? EMPTY_HISTORY;
    replaceHistory(id, { ...previous, batches: [...previous.batches, batch] });
    void saveLogBatch(id, batch).catch(storageFailed);
  }

  async function refresh() {
    setLoading(true);
    setError("");
    try {
      const data = await (await request("devices")).json() as { devices: Device[] };
      setDevices(data.devices);
      setDeviceId(previous => data.devices.some(device => device.id === previous) ? previous : data.devices[0]?.id || previous);
    } catch (err) {
      setError(message(err));
      setDevices([]);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    let cancelled = false;
    void readConsoleHistory().then(saved => {
      if (cancelled) return;
      historyRef.current = saved;
      setHistory(saved);
      setDeviceId(previous => previous || Object.keys(saved)[0] || "");
    }).catch(err => { if (!cancelled) storageFailed(err); }).finally(() => {
      if (!cancelled) setHistoryReady(true);
    });
    void refresh();
    return () => {
      cancelled = true;
      capture.current?.abort();
      if (flushTimer.current) clearInterval(flushTimer.current);
    };
  }, []);

  useEffect(() => {
    setScope("auto");
    setReports([]);
    setSelectedReport(null);
    setProcesses(null);
  }, [deviceId]);

  useEffect(() => {
    if (!active || !deviceId) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      let delay = 650;
      try {
        const response = await request("foreground", { device_id: deviceId }, controller.signal);
        const data = await response.json() as { app: ForegroundApp | null };
        if (controller.signal.aborted) return;
        if (data.app) {
          rememberApp(deviceId, data.app);
          setDetectionStatus(`Foreground: ${data.app.name}`);
        } else {
          setDetectionStatus("Home screen or no foreground app. Keeping the last detected app.");
        }
      } catch (err) {
        if (controller.signal.aborted) return;
        setDetectionStatus(`${message(err)}. Watching foreground events in the system log.`);
        delay = 2000;
      }
      if (!controller.signal.aborted) timer = setTimeout(poll, delay);
    }
    void poll();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [active, deviceId]);

  useEffect(() => {
    if (!active) return;
    const savePending = () => flush(deviceId);
    window.addEventListener("pagehide", savePending);
    return () => window.removeEventListener("pagehide", savePending);
  }, [active, deviceId]);

  const filterBatch = useMemo(() => {
    const query = filter.trim().toLowerCase();
    if (!selectedApp && !query && !issuesOnly) return (batch: string[]) => batch;
    const appMatches = selectedApp ? matchApp(selectedApp) : () => true;
    // Captured batches are immutable. Reuse earlier matches while new batches
    // arrive so long recordings do not need to be filtered from scratch.
    const cache = new WeakMap<string[], string[]>();
    return (batch: string[]) => {
      const previous = cache.get(batch);
      if (previous) return previous;
      const matches = batch.filter(line => appMatches(line) && (!query || line.toLowerCase().includes(query)) && (!issuesOnly || ISSUE_PATTERN.test(line)));
      cache.set(batch, matches);
      return matches;
    };
  }, [selectedApp, filter, issuesOnly]);
  const visible = useMemo(() => displayed ? batches.map(filterBatch) : [], [batches, filterBatch, displayed]);
  const matchingCount = countLines(visible);
  const end = Math.min(pageEnd ?? matchingCount, matchingCount);
  const beginning = Math.max(0, end - PAGE_LINES);
  const shown = sliceLines(visible, beginning, end);

  useEffect(() => {
    setPageEnd(null);
  }, [deviceId, scope, selectedApp?.identifier, filter, issuesOnly]);

  useEffect(() => {
    if (displayed && follow && pageEnd === null && output.current) output.current.scrollTop = output.current.scrollHeight;
  }, [visible, follow, pageEnd, displayed]);

  async function start() {
    if (!deviceId || capture.current || !historyReady) return;
    const controller = new AbortController();
    capture.current = controller;
    setActive(true);
    setError("");
    setStatus("Connecting…");
    setDetectionStatus("Looking for the foreground app…");
    pending.current = [];
    remainder.current = "";
    flushTimer.current = setInterval(() => flush(deviceId), 500);
    function append(chunk: string) {
      const pieces = (remainder.current + chunk).split(/\r?\n/);
      remainder.current = pieces.pop() ?? "";
      for (const line of pieces) {
        pending.current.push(line);
        const app = foregroundFromLog(line);
        if (app) rememberApp(deviceId, app);
      }
      if (remainder.current.length > 65536) {
        pending.current.push(remainder.current);
        remainder.current = "";
      }
    }
    try {
      const response = await request("stream", { device_id: deviceId }, controller.signal);
      if (!response.body) throw new Error("The host bridge returned no log stream.");
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += value;
        const events = buffer.split("\n");
        buffer = events.pop() ?? "";
        for (const raw of events) {
          const event = JSON.parse(raw) as StreamEvent;
          if (event.type === "started") setStatus("Capturing");
          if (event.type === "log") append(event.text);
          if (event.type === "ended") setError(event.text);
        }
      }
      setStatus("Disconnected");
    } catch (err) {
      if (!controller.signal.aborted) {
        setError(message(err));
        setStatus("Disconnected");
      } else setStatus("Stopped");
    } finally {
      if (remainder.current) pending.current.push(remainder.current);
      remainder.current = "";
      if (flushTimer.current) clearInterval(flushTimer.current);
      flushTimer.current = null;
      flush(deviceId);
      capture.current = null;
      setActive(false);
    }
  }

  function clearLogs() {
    pending.current = [];
    remainder.current = "";
    const previous = historyRef.current[deviceId] ?? EMPTY_HISTORY;
    replaceHistory(deviceId, { ...previous, batches: [] });
    setPageEnd(null);
    void clearSavedLogs(deviceId).catch(storageFailed);
  }

  async function loadDetails(kind: "processes" | "crashes") {
    setDetailsLoading(true);
    setError("");
    try {
      const response = await request(kind, { device_id: deviceId, name: crashName });
      const data = await response.json();
      if (kind === "processes") {
        setProcesses(data.text || "No processes returned.");
        setSelectedReport(null);
      } else {
        setReports(data.reports);
        setSelectedReport(data.reports[0] ?? null);
        setProcesses(null);
        if (!data.reports.length) setError("No matching crash reports. Try the executable name as it appears in the logs.");
      }
    } catch (err) {
      setError(message(err));
    } finally {
      setDetailsLoading(false);
    }
  }

  if (!displayed) return null;

  const offlineDevices = Array.from(new Set([...Object.keys(history), deviceId])).filter(id => id && !devices.some(device => device.id === id));
  return (
    <section className="iphone-logs">
      <header className="iphone-logs-header">
        <div><h1>iPhone console</h1><p>Start capture, then open the app on your iPhone. Logs are kept until cleared.</p></div>
        <span className={`iphone-log-status ${active ? "live" : ""}`} role="status">{active && <span className="iphone-log-dot" />}{status}</span>
      </header>
      <div className="iphone-log-controls">
        <label>USB device<select value={deviceId} disabled={active || loading || detailsLoading} onChange={event => setDeviceId(event.target.value)}>
          <option value="">Select an iPhone</option>{devices.map(device => <option key={device.id} value={device.id}>{device.name === device.id ? device.id : `${device.name} (${device.id.slice(-6)})`}</option>)}
          {offlineDevices.map(id => <option key={id} value={id}>Saved device ({id.slice(-8)})</option>)}
        </select></label>
        <button className="btn btn-secondary" onClick={refresh} disabled={active || loading || detailsLoading}>{loading ? "Connecting…" : "Refresh devices"}</button>
        <button className="btn" disabled={!connected || loading || active || !historyReady} onClick={start}>Start capture</button>
        <button className="btn btn-secondary" disabled={!active} onClick={() => capture.current?.abort()}>Stop</button>
      </div>
      {error && <div className="iphone-log-error" role="alert">{error}</div>}
      {storageError && <div className="iphone-log-error" role="alert">{storageError}</div>}
      <div className="iphone-log-apps">
        <label>App filter<select value={scope} onChange={event => setScope(event.target.value)}>
          <option value="auto">Auto · {apps[0]?.name || "Detect opened app"}</option>
          <option value="all">All device processes</option>
          {apps.map(app => <option key={app.identifier} value={app.identifier}>{app.name} ({app.identifier})</option>)}
        </select></label>
        <div className="iphone-log-app-info">
          {selectedApp && <strong>{selectedApp.name} <span className="mono">{selectedApp.identifier}{selectedApp.processName && ` · ${selectedApp.processName}`}</span></strong>}
          <span className="iphone-log-hint" role="status">{active ? detectionStatus : selectedApp ? "Last detected app retained" : "Automatic filtering follows the foreground app during capture."}</span>
        </div>
      </div>
      <div className="iphone-log-controls iphone-log-filters">
        <label className="iphone-log-query">Search logs<input placeholder="Process name, bundle ID or message" value={filter} onChange={event => setFilter(event.target.value)} /></label>
        <label className="iphone-log-check"><input type="checkbox" checked={issuesOnly} onChange={event => setIssuesOnly(event.target.checked)} /> Errors & crashes</label>
        <label className="iphone-log-check"><input type="checkbox" checked={follow && pageEnd === null} onChange={event => { setFollow(event.target.checked); setPageEnd(event.target.checked || !end ? null : end); }} /> Auto-scroll</label>
        <button className="btn btn-secondary" disabled={!deviceId || !historyReady || (!retainedCount && !active)} title="Clear all saved logs for this device" onClick={clearLogs}>Clear history</button>
        <button className="btn btn-secondary" disabled={!matchingCount} onClick={() => download("iphone-console.log", visible.filter(batch => batch.length).map(batch => batch.join("\n")).join("\n"))}>Export logs</button>
      </div>
      <div className="iphone-log-count"><span>{matchingCount.toLocaleString()} matching / {retainedCount.toLocaleString()} retained lines {historyReady && !storageError && "· Saved locally"}</span>
        <div className="iphone-log-pagination"><span>{end > beginning ? `${(beginning + 1).toLocaleString()}–${end.toLocaleString()}` : "0"}</span><button className="btn btn-secondary" disabled={beginning === 0} onClick={() => { setPageEnd(beginning); setFollow(false); }}>Older</button>
          <button className="btn btn-secondary" disabled={end >= matchingCount} onClick={() => setPageEnd(Math.min(end + PAGE_LINES, matchingCount))}>Newer</button>
          <button className="btn btn-secondary" disabled={pageEnd === null && follow} onClick={() => { setPageEnd(null); setFollow(true); }}>Latest</button></div>
      </div>
      <div className="iphone-log-output mono" ref={output} aria-label="Device log output" tabIndex={0} onWheel={event => { if (event.deltaY < 0 && follow && pageEnd === null) { setPageEnd(end); setFollow(false); } }}>
        {!matchingCount && <div className="iphone-log-empty">{!historyReady ? "Loading saved logs…" : retainedCount ? "No logs match the current filter. Select All device processes to view the complete history." : active ? "Waiting for device logs…" : "Start capture to see live device logs here."}</div>}
        {shown.map((line, index) => <div key={beginning + index} className={ISSUE_PATTERN.test(line) ? "iphone-log-issue" : ""}>{line || " "}</div>)}
      </div>
      <div className="iphone-log-controls iphone-log-details">
        <button className="btn btn-secondary" disabled={!connected || detailsLoading} onClick={() => loadDetails("processes")}>Running processes</button>
        <button className="btn btn-secondary" disabled={!connected || detailsLoading || !crashName} onClick={() => loadDetails("crashes")}>Fetch crash reports</button>
        <span className="iphone-log-hint">{detailsLoading ? "Reading device…" : crashName ? `Crash report lookup: ${crashName}` : "Select an app or enter its executable name to find saved crash reports."}</span>
      </div>
      {(processes !== null || reports.length > 0 && selectedReport) && <div className="iphone-log-inspector">
        <div className="iphone-log-controls">
          {processes !== null ? <strong>Running processes</strong> : <select aria-label="Crash report" value={selectedReport?.name} onChange={event => setSelectedReport(reports.find(report => report.name === event.target.value) ?? null)}>{reports.map((report, index) => <option key={`${report.name}-${index}`} value={report.name}>{report.name}</option>)}</select>}
          {processes === null && selectedReport && <button className="btn btn-secondary" onClick={() => download(selectedReport.name, selectedReport.text)}>Download report</button>}
          <button className="btn btn-secondary" onClick={() => { setProcesses(null); setSelectedReport(null); }}>Close</button>
        </div>
        <pre>{processes ?? selectedReport?.text}{selectedReport?.truncated && "\n[Report truncated]"}</pre>
      </div>}
    </section>
  );
}
