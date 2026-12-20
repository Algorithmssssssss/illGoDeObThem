import { useEffect, useRef, useState, type FormEvent } from "react";
import { analyzeLocally, listLocalModels, localCompletion, requiresBrowserConnection } from "../localAnalysisProvider";

type ScanPlatform = "android" | "ios" | "web";
type Provider = "opencode-go" | "custom";

interface Scan {
  id: string;
  platform: ScanPlatform;
  label: string;
}

interface Message {
  role: "user" | "assistant";
  content: string;
  evidence?: string[];
}

const scanGroups: { platform: ScanPlatform; label: string }[] = [
  { platform: "android", label: "AndroidDeOb" },
  { platform: "ios", label: "iOSDeOb" },
  { platform: "web", label: "WebDeOb" },
];

const defaultModel = "kimi-k3";
const reportPrompt = "Generate an application analysis report covering the app overview, key observations, evidence, coverage limits, and remediation priorities.";
const apiPath = "/api/agent-analysis";
const baseUrlSetting = "deob.agentAnalysis.baseUrl";
const directConnectionSetting = "deob.agentAnalysis.directConnection";

function newSessionId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return `ses_${Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

async function readResponse<T>(response: Response): Promise<T> {
  const contentType = response.headers.get("content-type") ?? "";
  const routeUnavailable = "The Agentic Analysis API is unavailable at this address. Open the full dashboard and check that the API is running the same release as the web app.";
  if (response.ok && !contentType.includes("application/json")) throw new Error(routeUnavailable);
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    if (response.status === 404 && (!error || error.detail === "Not Found")) throw new Error(routeUnavailable);
    throw new Error(typeof error?.detail === "string" ? error.detail : "Agentic Analysis is unavailable. Try again.");
  }
  return response.json();
}

function downloadReport(content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: "text/markdown;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "application-analysis.md";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function AgentAnalysisPage({ active, preferredScanId }: { active: boolean; preferredScanId: string | null }) {
  const [scans, setScans] = useState<Scan[]>([]);
  const [scanId, setScanId] = useState("");
  const [customHost, setCustomHost] = useState<string | null>(null);
  const [baseUrl, setBaseUrl] = useState(() => {
    try { return localStorage.getItem(baseUrlSetting) ?? ""; }
    catch { return ""; }
  });
  const [directConnection, setDirectConnection] = useState(() => {
    try { return localStorage.getItem(directConnectionSetting) === "true"; }
    catch { return false; }
  });
  const [provider, setProvider] = useState<Provider>("opencode-go");
  const [model, setModel] = useState(defaultModel);
  const [apiKey, setApiKey] = useState("");
  const [checkingConnection, setCheckingConnection] = useState(false);
  const [loadingModels, setLoadingModels] = useState(false);
  const [availableModels, setAvailableModels] = useState<string[]>([]);
  const [connectionStatus, setConnectionStatus] = useState<{ text: string; failed?: boolean } | null>(null);
  const [sessionId, setSessionId] = useState(newSessionId);
  const [messages, setMessages] = useState<Message[]>([]);
  const [question, setQuestion] = useState("");
  const [pendingQuestion, setPendingQuestion] = useState("");
  const [error, setError] = useState("");
  const [scanError, setScanError] = useState("");
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);
  const conversation = useRef<HTMLDivElement>(null);
  const request = useRef<AbortController | null>(null);
  const preferredScan = useRef(preferredScanId);
  const selected = scans.find((scan) => scan.id === scanId);
  const busy = !!pendingQuestion;
  const automaticLocal = requiresBrowserConnection(baseUrl.trim());
  const local = provider === "custom" && (directConnection || automaticLocal);
  const providerConfigured = !!(model.trim() && (local ? baseUrl.trim() : apiKey.trim() && (provider !== "custom" || baseUrl.trim() || customHost)));
  const canSend = !!(selected && providerConfigured && !busy && !checkingConnection && !loadingModels && !loading && !scanError);

  useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    setLoading(true);
    setScanError("");
    fetch(`${apiPath}/scans`, { signal: controller.signal })
      .then(readResponse<{ scans: Scan[]; custom_provider_host: string | null }>)
      .then((result) => {
        if (controller.signal.aborted) return;
        setScans(result.scans);
        setCustomHost(result.custom_provider_host);
        setScanId((previous) => previous || result.scans.find((scan) => scan.id === preferredScan.current)?.id || result.scans[0]?.id || "");
      })
      .catch((err) => { if (!controller.signal.aborted) setScanError(err.message); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [active, revision]);

  useEffect(() => () => request.current?.abort(), []);

  useEffect(() => {
    if (active && conversation.current) conversation.current.scrollTop = conversation.current.scrollHeight;
  }, [active, messages, pendingQuestion]);

  function resetConversation() {
    setMessages([]);
    setQuestion("");
    setError("");
    setSessionId(newSessionId());
  }

  function changeBaseUrl(value: string) {
    setBaseUrl(value);
    if (value.trim() !== baseUrl.trim()) {
      setApiKey("");
      setAvailableModels([]);
      setConnectionStatus(null);
      resetConversation();
    }
    try { localStorage.setItem(baseUrlSetting, value.trim()); }
    catch { /* The setting remains available for the current page. */ }
  }

  function changeConnection(value: boolean) {
    setDirectConnection(value);
    setApiKey("");
    setConnectionStatus(null);
    resetConversation();
    try { localStorage.setItem(directConnectionSetting, String(value)); }
    catch { /* The setting remains available for the current page. */ }
  }

  async function loadModels() {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setLoadingModels(true);
    setConnectionStatus(null);
    try {
      const models = await listLocalModels(baseUrl.trim(), apiKey.trim(), controller.signal);
      setAvailableModels(models);
      if (!model.trim() && models.length === 1) setModel(models[0]);
      setConnectionStatus({ text: models.length ? "Choose an advertised model and click Test connection to check that it runs." : "The provider did not list any models." });
    } catch (err) {
      if (!controller.signal.aborted) setConnectionStatus({ text: err instanceof Error ? err.message : "Could not load models.", failed: true });
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setLoadingModels(false);
    }
  }

  async function checkConnection() {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setCheckingConnection(true);
    setConnectionStatus(null);
    try {
      if (local) {
        await localCompletion(baseUrl.trim(), model.trim(), apiKey.trim(), [{ role: "user", content: "Reply with OK." }], controller.signal);
        setConnectionStatus({ text: `Connection successful using ${model.trim()}.` });
        return;
      }
      const response = await fetch(`${apiPath}/test-connection`, {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/json", "X-Analysis-API-Key": apiKey.trim() },
        body: JSON.stringify({ provider, model: model.trim(), base_url: provider === "custom" ? baseUrl.trim() : "", session_id: newSessionId() }),
      });
      const result = await readResponse<{ model: string }>(response);
      setConnectionStatus({ text: `Connection successful using ${result.model}.` });
    } catch (err) {
      if (!controller.signal.aborted) {
        setConnectionStatus({ text: err instanceof Error ? err.message : "Could not check the connection.", failed: true });
      }
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setCheckingConnection(false);
    }
  }

  async function send(prompt: string) {
    if (!canSend || !selected || !prompt || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setPendingQuestion(prompt);
    setError("");
    const userMessage: Message = { role: "user", content: prompt };
    try {
      const history = [...messages.slice(-8), userMessage].map(({ role, content }) => ({ role, content }));
      const result = local ? await analyzeLocally(
        `${apiPath}/evidence/${selected.platform}/${encodeURIComponent(selected.id)}`,
        baseUrl.trim(), model.trim(), apiKey.trim(), history, controller.signal,
      ) : await fetch(`${apiPath}/chat`, {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/json", "X-Analysis-API-Key": apiKey.trim() },
        body: JSON.stringify({
          platform: selected.platform, scan_id: selected.id, provider, model: model.trim(), session_id: sessionId,
          base_url: provider === "custom" ? baseUrl.trim() : "",
          messages: history,
        }),
      }).then(readResponse<{ answer: string; evidence_sections: string[] }>);
      setMessages((previous) => [...previous, userMessage, { role: "assistant", content: result.answer, evidence: result.evidence_sections }]);
      if (prompt === question.trim()) setQuestion("");
    } catch (err) {
      if (!controller.signal.aborted) setError(err instanceof Error ? err.message : "Could not analyze this scan.");
    } finally {
      request.current = null;
      if (!controller.signal.aborted) setPendingQuestion("");
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void send(question.trim());
  }

  return (
    <main className="agent-analysis" hidden={!active}>
      <div className="agent-layout">
        <aside className="agent-settings" aria-label="Analysis setup">
          <div className="agent-card">
            <div className="agent-card-heading">
              <h2>Scan</h2>
              <button className="btn btn-secondary" type="button" disabled={loading || busy} onClick={() => setRevision((value) => value + 1)}>Refresh</button>
            </div>
            <label htmlFor="agent-scan">Saved scan</label>
            <select id="agent-scan" value={selected?.id ?? ""} disabled={busy || loading || scans.length === 0}
              onChange={(event) => { setScanId(event.target.value); resetConversation(); }}>
              <option value="" disabled>{loading ? "Loading scans…" : "Select a scan"}</option>
              {scanGroups.map(({ platform, label }) => {
                const group = scans.filter((scan) => scan.platform === platform);
                return group.length > 0 && <optgroup key={platform} label={label}>
                  {group.map((scan) => <option key={scan.id} value={scan.id}>{scan.label}</option>)}
                </optgroup>;
              })}
            </select>
            {scanError && <p className="agent-error" role="alert">{scanError}</p>}
            {!loading && !scanError && scans.length === 0 && <p>Finish a mobile scan or save a WebDeOb capture to get started.</p>}
            {!loading && !scanError && scans.length > 0 && !selected && <p>The previous scan is unavailable. Select another scan to continue.</p>}
          </div>
          <fieldset className="agent-card" disabled={busy || checkingConnection || loadingModels}>
            <legend>Model provider</legend>
            <label htmlFor="agent-provider">Provider</label>
            <select id="agent-provider" value={provider} onChange={(event) => {
              const next = event.target.value as Provider;
              setProvider(next);
              setModel(next === "opencode-go" ? defaultModel : "");
              setApiKey("");
              setAvailableModels([]);
              setConnectionStatus(null);
              resetConversation();
            }}>
              <option value="opencode-go">OpenCode Go</option>
              <option value="custom">Custom OpenAI-compatible provider</option>
            </select>
            {provider === "custom" && <>
              <label htmlFor="agent-base-url">Base URL</label>
              <input id="agent-base-url" type="url" value={baseUrl} maxLength={2048} placeholder="https://api.example.com/v1"
                spellCheck={false} aria-describedby="agent-url-help" onChange={(event) => changeBaseUrl(event.target.value)} />
              <label className="agent-direct"><input type="checkbox" checked={local} disabled={automaticLocal}
                onChange={(event) => changeConnection(event.target.checked)} /> Connect from this browser (local/private)</label>
              <p id="agent-url-help">{local
                ? `Enter a local or private HTTP(S) URL, such as http://localhost:11434/v1. Allow ${window.location.origin} in your provider’s CORS settings.`
                : `Enter the provider’s public HTTPS URL.${customHost ? ` Leave blank to use ${customHost}.` : ""}`}</p>
            </>}
            <label htmlFor="agent-model">Model ID</label>
            <input id="agent-model" value={model} maxLength={160} spellCheck={false} list={local ? "agent-local-models" : undefined} onChange={(event) => {
              setModel(event.target.value);
              setConnectionStatus(null);
              if (messages.length > 0) resetConversation();
            }} />
            {local && <datalist id="agent-local-models">
              {availableModels.map((id) => <option key={id} value={id} />)}
            </datalist>}
            <label htmlFor="agent-key">API key{local ? " (optional)" : ""}</label>
            <input id="agent-key" type="password" value={apiKey} maxLength={1024} autoComplete="off" spellCheck={false}
              onChange={(event) => { setApiKey(event.target.value); setConnectionStatus(null); }} />
            <p className="agent-provider-actions">
              {local && <button className="btn btn-secondary" type="button" disabled={!baseUrl.trim()}
                onClick={() => void loadModels()}>{loadingModels ? "Loading models…" : "Load models"}</button>}
              <button className="btn btn-secondary" type="button" disabled={!providerConfigured}
                onClick={() => void checkConnection()}>{checkingConnection ? "Testing…" : "Test connection"}</button>
            </p>
            {connectionStatus && <p className={connectionStatus.failed ? "agent-error" : undefined} role="status">{connectionStatus.text}</p>}
            <p>The key stays in memory until you leave or reload the dashboard. Analysis sends selected scan evidence and your conversation to the model provider.</p>
          </fieldset>
        </aside>

        <section className="agent-chat" aria-labelledby="agent-chat-heading">
          <div className="agent-card-heading agent-chat-header">
            <div>
              <h2 id="agent-chat-heading">Analysis conversation</h2>
              {selected && <p title={selected.label}>{selected.label}</p>}
            </div>
            <button className="btn btn-secondary" type="button" disabled={busy || messages.length === 0} onClick={resetConversation}>New conversation</button>
          </div>
          <div className="agent-messages" role="log" aria-label="Analysis messages" ref={conversation}>
            {messages.length === 0 && !busy && <div className="agent-empty">
              <h3>Ask about a scan</h3>
              <p>Pick a saved scan and enter an API key. Ask a specific question or generate a report covering the available evidence.</p>
            </div>}
            {messages.map((message, index) => (
              <article className={`agent-message agent-${message.role}`} key={index}>
                <header>{message.role === "user" ? "You" : "Agentic Analysis"}</header>
                <div className="agent-message-text">{message.content}</div>
                {message.role === "assistant" && <footer>
                  {!!message.evidence?.length && <span>Evidence read · {message.evidence.map((section) => section.replace(/_/g, " ")).join(", ")}</span>}
                  <button className="btn btn-secondary" type="button" onClick={() => downloadReport(message.content)}>Download Markdown</button>
                </footer>}
              </article>
            ))}
            {busy && <article className="agent-message agent-user">
              <header>You</header><div className="agent-message-text">{pendingQuestion}</div>
            </article>}
            {busy && <p className="agent-status" role="status">Reviewing the scan…</p>}
          </div>

          <form className="agent-composer" onSubmit={submit}>
            {error && <p className="agent-error" role="alert">{error}</p>}
            <label htmlFor="agent-question">Question</label>
            <textarea id="agent-question" placeholder="What permissions does this app request?" rows={2} maxLength={4000}
              value={question} disabled={busy} onChange={(event) => setQuestion(event.target.value)} />
            <div className="agent-composer-actions">
              <button className="btn btn-secondary" type="button" disabled={!canSend} onClick={() => void send(reportPrompt)}>Generate report</button>
              <button className="btn agent-send" type="submit" disabled={!canSend || !question.trim()}>Send</button>
            </div>
          </form>
        </section>
      </div>
    </main>
  );
}
