import {
  readRuntimeHar, recorderCapabilities, recordRuntimePage, releaseInteractiveRecording,
  startInteractiveRecording, stopInteractiveRecording,
  type RecordedPage, type RuntimeRecording, type RuntimeRequest,
} from "../webRuntime";
import { Fragment, useEffect, useRef, useState, type FormEvent } from "react";

interface SavedCapture {
  id: string;
  url: string;
  created_at: string;
  file_count: number;
}

interface CaptureFile {
  id: number;
  url: string;
  kind: "page" | "script" | "style" | "config" | "asset" | "map" | "mapped";
  name?: string;
  browser?: boolean;
  content_type: string;
  size: number;
}

interface EndpointReference {
  endpoint: string;
  method: string | null;
  destination: string | null;
  file_id: number;
  line: number;
  evidence: string;
}

interface EnvironmentFinding {
  name: string;
  secret: boolean;
  value: string | null;
  file_id: number;
  line: number;
}

interface CaptureDetail extends SavedCapture {
  files: CaptureFile[];
  notes: string[];
  endpoints: EndpointReference[];
  endpoints_truncated: boolean;
  environment: EnvironmentFinding[];
  environment_truncated: boolean;
}

const capturesPath = "/api/webdeob/captures";

async function readJson<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(path, options);
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new Error(typeof error?.detail === "string" ? error.detail : "Could not load the web capture.");
  }
  return response.json();
}

interface InteractiveSession {
  sessionId: string;
  captureId: string;
}

const sessionKey = "webdeob.interactive-recording";

function loadInteractiveSession(): InteractiveSession | null {
  try {
    const value = JSON.parse(sessionStorage.getItem(sessionKey) ?? "null");
    return typeof value?.sessionId === "string" && typeof value?.captureId === "string" ? value : null;
  } catch {
    return null;
  }
}

function rememberInteractiveSession(session: InteractiveSession | null) {
  try {
    if (session) sessionStorage.setItem(sessionKey, JSON.stringify(session));
    else sessionStorage.removeItem(sessionKey);
  } catch {
    // Recording still works when the dashboard cannot use session storage.
  }
}

export default function WebDeObPage() {
  const [url, setUrl] = useState("");
  const [captures, setCaptures] = useState<SavedCapture[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [recording, setRecording] = useState(false);
  const [recorderAvailable, setRecorderAvailable] = useState(false);
  const [interactiveAvailable, setInteractiveAvailable] = useState(false);
  const [interactive, setInteractive] = useState(loadInteractiveSession);
  const [notice, setNotice] = useState("");
  const [runtimeCapture, setRuntimeCapture] = useState<string | null>(null);
  const [captureRevision, setCaptureRevision] = useState(0);
  const [error, setError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    readJson<SavedCapture[]>(capturesPath, { signal: controller.signal })
      .then(saved => {
        setCaptures(current => [...current, ...saved.filter(item => !current.some(row => row.id === item.id))]);
        setSelected(current => current ?? saved[0]?.id ?? null);
      })
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, []);

  useEffect(() => {
    let mounted = true;
    void recorderCapabilities().then(capabilities => {
      if (!mounted) return;
      setRecorderAvailable(!!capabilities?.available);
      setInteractiveAvailable(!!capabilities?.interactive);
    });
    return () => { mounted = false; };
  }, []);

  async function saveRecording(captureId: string, data: RecordedPage) {
    await readJson<RuntimeRecording>(`${capturesPath}/${captureId}/runtime`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data.recording),
    });
    setRuntimeCapture(captureId);
    if (data.browserSources || data.sources?.length) {
      const resource = data.browserSources ? "browser-sources" : "observed-sources";
      const updated = await readJson<SavedCapture>(`${capturesPath}/${captureId}/${resource}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data.browserSources ?? data.sources),
      });
      setCaptures(current => current.map(row => row.id === updated.id ? updated : row));
    }
  }

  async function stopRecording() {
    if (!interactive || busy) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const result = await stopInteractiveRecording(interactive.sessionId);
      if (result) {
        await saveRecording(interactive.captureId, result);
        releaseInteractiveRecording(interactive.sessionId);
        setNotice(result.notice ? `${result.notice} Results saved.` : "Recording saved.");
      } else {
        setError("The recording is no longer available. Start a new recording.");
      }
      setSelected(interactive.captureId);
      setCaptureRevision(value => value + 1);
      rememberInteractiveSession(null);
      setInteractive(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || interactive) return;
    const action = (event.nativeEvent as SubmitEvent).submitter?.getAttribute("value");
    const browserOnly = action === "browser" || action === "interactive";
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const saved = await readJson<SavedCapture>(capturesPath, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim(), browser_only: browserOnly }),
      });
      setCaptures(current => [saved, ...current.filter(row => row.id !== saved.id)]);
      if (action === "interactive") {
        const sessionId = await startInteractiveRecording(saved.url);
        const session = { sessionId, captureId: saved.id };
        rememberInteractiveSession(session);
        setInteractive(session);
      } else if (recorderAvailable) {
        setRecording(true);
        try {
          await saveRecording(saved.id, await recordRuntimePage(saved.url));
        } catch (err) {
          setError(`Source capture saved. ${(err as Error).message}`);
        } finally {
          setRecording(false);
        }
      }
      setSelected(saved.id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="content webdeob">
      <form onSubmit={submit} className="webdeob-form">
        <label htmlFor="webdeob-url">Website URL</label>
        <input id="webdeob-url" className="search-input" type="url" required maxLength={4096}
          placeholder="https://your-app.example/" value={url} onChange={event => setUrl(event.target.value)} />
        <button className="btn" disabled={busy || !!interactive}>{recording ? "Recording page…" : busy ? "Capturing…" : "Capture source"}</button>
        {recorderAvailable && <button className="btn" type="submit" value="browser" disabled={busy || !!interactive}>
          Capture Browser Sources
        </button>}
        {interactive && <button className="btn" type="button" disabled={busy} onClick={() => void stopRecording()}>
          {busy ? "Saving recording…" : "Stop recording"}
        </button>}
        {!interactive && interactiveAvailable && <button className="btn" type="submit" value="interactive" disabled={busy}>
          Start recording
        </button>}
      </form>
      {interactive && <div className="notice" role="status">
        Recording in the app tab. Click through the app, then return here to stop and save.
      </div>}
      {notice && <div className="notice" role="status">{notice}</div>}
      {recorderAvailable && <small className="webdeob-recorder-status">Chrome runtime recorder connected</small>}
      {error && <div className="error-text" role="alert">{error}</div>}
      {captures.length > 0 && (
        <label className="webdeob-history">
          Saved captures
          <select className="search-input" value={selected ?? ""} onChange={event => setSelected(event.target.value)}>
            {captures.map(item => (
              <option value={item.id} key={item.id}>
                {item.url} · {new Date(item.created_at).toLocaleString()} · {item.file_count} files
              </option>
            ))}
          </select>
        </label>
      )}
      {selected ? <SavedSource key={`${selected}:${captureRevision}`} id={selected} showRuntime={selected === runtimeCapture} /> : (
        <div className="empty-state">Capture a site to inspect its HTML and same-origin source files.</div>
      )}
    </main>
  );
}

function SavedSource({ id, showRuntime }: { id: string; showRuntime: boolean }) {
  const path = `${capturesPath}/${id}`;
  const [capture, setCapture] = useState<CaptureDetail | null>(null);
  const [view, setView] = useState<"source" | "endpoints" | "runtime" | "environment">(showRuntime ? "runtime" : "endpoints");
  const [file, setFile] = useState(0);
  const [line, setLine] = useState<number | null>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    readJson<CaptureDetail>(path, { signal: controller.signal }).then(setCapture)
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [path]);

  if (error) return <div className="error-text" role="alert">{error}</div>;
  if (!capture) return <div className="empty-state">Loading capture…</div>;
  const active = capture.files.find(entry => entry.id === file);
  function openSource(entry: { file_id: number; line: number }) {
    setFile(entry.file_id);
    setLine(entry.line);
    setView("source");
  }
  return (
    <>
      <div className="view-toggle" role="group" aria-label="Capture view">
        <button className={`toggle-btn ${view === "endpoints" ? "active" : ""}`}
          aria-pressed={view === "endpoints"} onClick={() => setView("endpoints")}>
          API Endpoints ({capture.endpoints.length})
        </button>
        <button className={`toggle-btn ${view === "runtime" ? "active" : ""}`}
          aria-pressed={view === "runtime"} onClick={() => setView("runtime")}>Runtime Requests</button>
        <button className={`toggle-btn ${view === "environment" ? "active" : ""}`}
          aria-pressed={view === "environment"} onClick={() => setView("environment")}>
          Environment &amp; Secrets ({capture.environment.length})
        </button>
        <button className={`toggle-btn ${view === "source" ? "active" : ""}`}
          aria-pressed={view === "source"} onClick={() => setView("source")}>Source files ({capture.files.length})</button>
      </div>
      {view === "source" && capture.files.length > 0 && (
        <div className="webdeob-runtime-actions">
          <a className="btn" href={`${path}/sources.zip`}>Download source ZIP</a>
        </div>
      )}
      {view === "runtime" ? <RuntimeRequests path={`${path}/runtime`} /> : view === "environment" ? (
        <EnvironmentTable capture={capture} onOpen={openSource} />
      ) : view === "endpoints" ? (
        <EndpointTable capture={capture} onOpen={openSource} />
      ) : <div className="webdeob-browser">
        <nav aria-label="Captured files" className="panel webdeob-files">
          {capture.files.map(entry => (
            <button className={entry.id === file ? "selected" : ""} aria-pressed={entry.id === file}
              title={entry.url} key={entry.id} onClick={() => {
                setFile(entry.id);
                setLine(null);
              }}>
              <small>{{ page: "HTML", script: "JS", style: "CSS", config: "JSON", map: "MAP", mapped: "SRC", asset: "FILE" }[entry.kind]}</small>
              <span>{entry.name ?? (new URL(entry.url).origin === new URL(capture.url).origin
                ? entry.url.slice(new URL(entry.url).origin.length) : entry.url)}</span>
            </button>
          ))}
        </nav>
        {active && <SourceFile key={file} path={`${path}/files/${file}`} file={active} line={line} />}
      </div>}
      {capture.notes.length > 0 && (
        <details className="webdeob-notes">
          <summary>Capture notes ({capture.notes.length})</summary>
          <ul>{capture.notes.map(note => <li key={note}>{note}</li>)}</ul>
        </details>
      )}
    </>
  );
}

function EndpointTable({ capture, onOpen }: { capture: CaptureDetail; onOpen: (entry: EndpointReference) => void }) {
  if (!capture.endpoints.length) {
    return <div className="empty-state">No API endpoint references found in the captured HTML or JavaScript.</div>;
  }
  return (
    <section className="webdeob-endpoints panel" aria-label="API endpoint references">
      <div className="webdeob-endpoints-scroll">
        <table>
          <thead><tr><th>Endpoint</th><th>Destination API server</th><th>Method</th><th>Reference</th><th>Source file</th></tr></thead>
          <tbody>{capture.endpoints.map(entry => {
            const file = capture.files[entry.file_id];
            return (
              <tr key={`${entry.file_id}:${entry.method}:${entry.endpoint}`}>
                <td><code>{entry.endpoint}</code></td>
                <td>{entry.destination ?? "Unresolved"}</td>
                <td>{entry.method ?? "—"}</td>
                <td>{entry.evidence}</td>
                <td><button className="btn" title={file.url} onClick={() => onOpen(entry)}>
                  {file.url.slice(new URL(file.url).origin.length)} · line {entry.line}
                </button></td>
              </tr>
            );
          })}</tbody>
        </table>
      </div>
      <div className="notice small">Relative references use the captured origin. Runtime Requests shows where the browser sent each request.</div>
      {capture.endpoints_truncated && <div className="notice">Showing up to 500 references.</div>}
    </section>
  );
}

function EnvironmentTable({ capture, onOpen }: {
  capture: CaptureDetail;
  onOpen: (entry: EnvironmentFinding) => void;
}) {
  if (!capture.environment.length) {
    return <div className="empty-state">No environment settings or potential credentials found in this capture.</div>;
  }
  return (
    <section className="webdeob-endpoints panel" aria-label="Environment settings and potential credentials">
      <div className="webdeob-endpoints-scroll">
        <table>
          <thead><tr><th>Setting</th><th>Finding</th><th>Value</th><th>Source file</th></tr></thead>
          <tbody>{capture.environment.map((entry, index) => {
            const file = capture.files[entry.file_id];
            return (
              <tr key={index}>
                <td><code>{entry.name}</code></td>
                <td>{entry.secret ? "Potential credential" : "Environment setting"}</td>
                <td>{entry.secret ? "Masked" : <code>{entry.value}</code>}</td>
                <td><button className="btn" title={file.url} onClick={() => onOpen(entry)}>
                  {file.url.slice(new URL(file.url).origin.length)} · line {entry.line}
                </button></td>
              </tr>
            );
          })}</tbody>
        </table>
      </div>
      {capture.environment_truncated && <div className="notice">Showing up to 300 environment findings.</div>}
    </section>
  );
}

function RuntimeRequests({ path }: { path: string }) {
  const [recording, setRecording] = useState<RuntimeRecording | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const controller = new AbortController();
    readJson<RuntimeRecording | null>(path, { signal: controller.signal }).then(setRecording)
      .catch(err => { if (!controller.signal.aborted) setError(err.message); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [path]);

  async function importHar(file: File) {
    setBusy(true);
    setError("");
    try {
      const data = await readRuntimeHar(file);
      if (!data.requests.length) throw new Error("No API requests were found. Record the page with the Network panel open.");
      const saved = await readJson<RuntimeRecording>(path, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
      });
      setRecording(saved);
      setExpanded(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <div className="webdeob-runtime-actions">
        <input hidden ref={input} type="file" accept=".har,application/json" onChange={event => {
          const file = event.target.files?.[0];
          event.target.value = "";
          if (file) void importHar(file);
        }} />
        <button className="btn" disabled={loading || busy} onClick={() => input.current?.click()}>
          {busy ? "Importing…" : recording ? "Replace browser recording" : "Import browser recording"}
        </button>
        <span>Use the Chrome recorder for automatic capture, or import a sanitized HAR.</span>
      </div>
      {error && <div className="error-text" role="alert">{error}</div>}
      {loading ? <div className="empty-state">Loading recording…</div> : recording ? (
        <section className="webdeob-endpoints panel" aria-label="Recorded API requests">
          {!recording.requests.length ? <div className="notice">No API requests were observed during the page load.</div> :
          <div className="webdeob-endpoints-scroll">
            <table>
              <thead><tr><th>Request</th><th>Destination API server</th><th>Method</th><th>Status</th><th>Page</th><th>Initiator</th></tr></thead>
              <tbody>{recording.requests.map((entry, index) => (
                <Fragment key={index}>
                <tr>
                  <td>
                    <button className="webdeob-request-link" aria-expanded={expanded === index}
                      aria-controls={expanded === index ? `runtime-detail-${index}` : undefined}
                      onClick={() => setExpanded(expanded === index ? null : index)}>
                      <code>{entry.url}</code>
                    </button><br /><small>{entry.type}</small>
                  </td>
                  <td>{entry.destination ?? "Unavailable"}</td>
                  <td>{entry.method}</td>
                  <td>{entry.status ?? "—"}</td>
                  <td>{entry.page ?? "Unavailable"}</td>
                  <td>{entry.script ? <>{entry.script}{entry.line !== null && ` · line ${entry.line}`}</> : "Unavailable"}</td>
                </tr>
                {expanded === index && <tr className="webdeob-runtime-detail">
                  <td colSpan={6}><RuntimeRequestDetail entry={entry} id={`runtime-detail-${index}`} /></td>
                </tr>}
                </Fragment>
              ))}</tbody>
            </table>
          </div>}
          {recording.truncated && <div className="notice">Showing the first 1,000 API requests.</div>}
        </section>
      ) : <div className="empty-state">Import a recording to see the API requests the browser made.</div>}
    </>
  );
}

function RuntimeRequestDetail({ entry, id }: { entry: RuntimeRequest; id: string }) {
  const detail = entry.details;
  const requestSize = detail?.request_body_bytes ?? detail?.request_headers["content-length"];
  const responseSize = detail?.response_body_bytes ?? detail?.response_headers["content-length"];
  const body = detail?.has_request_body === true ? "Present" : detail?.has_request_body === false ? "None" : "Unknown";
  return (
    <section id={id} aria-label="Request and response details">
      {!detail && <p className="notice">This recording has summary metadata only. Record or import it again for headers and sizes.</p>}
      {detail && <p className="notice">JSON previews retain field names and structure. Text, numbers, and sensitive fields are masked.</p>}
      <div className="webdeob-runtime-detail-grid">
        <section>
          <h3>Request</h3>
          <dl>
            <dt>Method</dt><dd>{entry.method}</dd>
            <dt>URL</dt><dd>{entry.url}</dd>
            <dt>Query parameters</dt><dd>{detail?.query_parameters ?? "Unknown"}</dd>
            <dt>Body</dt><dd>{requestSize != null ? `${requestSize} bytes` : body}</dd>
          </dl>
          <RuntimeHeaders label="Request headers" headers={detail?.request_headers} />
          <RuntimeJson label="Request JSON" preview={detail?.request_json} />
        </section>
        <section>
          <h3>Response</h3>
          <dl>
            <dt>Status</dt><dd>{entry.status ?? "Unavailable"}</dd>
            <dt>Body size</dt><dd>{responseSize != null ? `${responseSize} bytes` : "Unknown"}</dd>
            <dt>Transferred</dt><dd>{detail?.transferred_bytes != null ? `${detail.transferred_bytes} bytes` : "Unknown"}</dd>
          </dl>
          <RuntimeHeaders label="Response headers" headers={detail?.response_headers} />
          <RuntimeJson label="Response JSON" preview={detail?.response_json} />
        </section>
      </div>
    </section>
  );
}

function RuntimeJson({ label, preview }: { label: string; preview?: { value: unknown } | null }) {
  return (
    <section aria-label={label}>
      <h4>{label}</h4>
      {preview ? <pre className="code-block webdeob-json-preview">{JSON.stringify(preview.value, null, 2)}</pre>
        : <span className="muted">No JSON preview recorded</span>}
    </section>
  );
}

function RuntimeHeaders({ label, headers }: { label: string; headers?: Record<string, string | null> }) {
  const entries = Object.entries(headers ?? {}).sort(([a], [b]) => a.localeCompare(b));
  return (
    <section aria-label={label}>
      <h4>{label}</h4>
      {entries.length ? <dl>{entries.map(([name, value]) => (
        <Fragment key={name}><dt><code>{name}</code></dt><dd>{value ?? "Masked"}</dd></Fragment>
      ))}</dl> : <span className="muted">No headers recorded</span>}
    </section>
  );
}

function SourceFile({ path, file, line }: { path: string; file: CaptureFile; line: number | null }) {
  const [result, setResult] = useState<{ source: string | null } | null>(null);
  const highlight = useRef<HTMLElement>(null);
  const [error, setError] = useState("");
  useEffect(() => {
    const controller = new AbortController();
    readJson<{ source: string | null }>(path, { signal: controller.signal }).then(setResult)
      .catch(err => { if (!controller.signal.aborted) setError(err.message); });
    return () => controller.abort();
  }, [path]);
  const source = result?.source ?? null;
  useEffect(() => {
    highlight.current?.scrollIntoView({ block: "center", inline: "nearest" });
  }, [source, line]);
  const lines = line !== null && source !== null ? source.split("\n") : null;
  return (
    <section className="panel webdeob-source" aria-label="Saved source">
      <div className="panel-heading" title={file.url}>{file.name ?? file.url}</div>
      {result?.source === null && <div className="notice">
        {file.content_type} · {file.size.toLocaleString()} bytes · <a className="btn" href={`${path}/download`}>Download file</a>
      </div>}
      {error ? <div role="alert" className="error-text">{error}</div>
        : result?.source !== null && <pre className="code-block">{lines && line !== null ? <>
          {lines.slice(0, line - 1).map(text => text + "\n").join("")}
          <mark ref={highlight} aria-label={`Line ${line}`}>{lines[line - 1]}</mark>
          {line < lines.length && "\n" + lines.slice(line).join("\n")}
        </> : source ?? "Loading source…"}</pre>}
    </section>
  );
}
