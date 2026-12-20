type Message = { role: string; content: string | null; tool_calls?: ToolCall[]; tool_call_id?: string; reasoning_content?: string };
type ToolCall = { id: string; type: string; function: { name: string; arguments: string } };
type EvidenceTool = { function: { parameters: { properties: { section: { enum: string[] } } } } };

export function requiresBrowserConnection(baseUrl: string) {
  try {
    const url = new URL(baseUrl);
    const host = url.hostname.replace(/\.$/, "");
    return url.protocol === "http:" || host === "localhost" || host.endsWith(".localhost")
      || host.endsWith(".local") || host === "[::1]" || /^\[(?:fc|fd|fe[89ab])/i.test(host)
      || (/^(?:\d+\.){3}\d+$/.test(host)
        && /^(?:127\.|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(host));
  } catch {
    return false;
  }
}

function apiUrl(baseUrl: string, endpoint: string) {
  let url: URL;
  try { url = new URL(baseUrl); }
  catch { throw new Error("Enter a valid local HTTP or HTTPS Base URL."); }
  if (!(["http:", "https:"].includes(url.protocol)) || url.username || url.password || url.search || url.hash) {
    throw new Error("Enter an HTTP or HTTPS Base URL without credentials, a query, or a fragment.");
  }
  const path = url.pathname.replace(/\/+$/, "").replace(/\/chat\/completions$/, "");
  url.pathname = `${path}/${endpoint}`;
  return url;
}

async function localRequest(url: URL, apiKey: string, signal: AbortSignal, body?: object) {
  const headers = new Headers();
  if (body) headers.set("Content-Type", "application/json");
  const key = apiKey.replace(/^Bearer\s+/i, "").trim();
  if (key) headers.set("Authorization", `Bearer ${key}`);
  const timeout = AbortSignal.timeout(120_000);
  return fetch(url, {
    method: body ? "POST" : "GET", headers, credentials: "omit", redirect: "error",
    signal: AbortSignal.any([signal, timeout]),
    body: body ? JSON.stringify(body) : undefined,
  }).catch((error) => {
    if (signal.aborted) throw error;
    if (timeout.aborted) throw new Error("The local provider timed out.");
    throw new Error(`Could not reach the provider from this browser. Check the Base URL, allow ${window.location.origin} in the provider’s CORS settings, and grant local network access if prompted.`);
  });
}

export async function listLocalModels(baseUrl: string, apiKey: string, signal: AbortSignal): Promise<string[]> {
  const response = await localRequest(apiUrl(baseUrl, "models"), apiKey, signal);
  if (!response.ok) throw new Error(`The provider’s model list returned HTTP ${response.status}. You can enter the model ID manually.`);
  const result = await response.json().catch(() => null);
  if (!Array.isArray(result?.data)) throw new Error("The provider returned an invalid model list.");
  return [...new Set<string>(result.data.flatMap((entry: { id?: unknown } | null) =>
    typeof entry?.id === "string" && entry.id.length <= 160 ? [entry.id] : []))].sort();
}

export async function localCompletion(baseUrl: string, model: string, apiKey: string, messages: Message[],
  signal: AbortSignal, tool?: EvidenceTool, final = false): Promise<Message> {
  const response = await localRequest(apiUrl(baseUrl, "chat/completions"), apiKey, signal, {
    model, messages, max_tokens: tool ? 8000 : 2048,
    ...(tool && { tools: [tool], tool_choice: final ? "none" : "auto" }),
  });
  const result = await response.json().catch(() => null);
  if (!response.ok) {
    const detail = result?.error?.message ?? result?.error;
    if (response.status === 404 && typeof detail === "string" && /\bmodel\b.*\bnot found\b/i.test(detail)) {
      throw new Error(`The provider could not load ${model}. Check that this model can run on the provider, or choose another model.`);
    }
    throw new Error(`The local provider returned HTTP ${response.status}. Check the Base URL, model ID, and API key.`);
  }
  const message = result?.choices?.[0]?.message;
  if (!message || (typeof message.content !== "string" && !Array.isArray(message.tool_calls))) {
    throw new Error("The local provider returned an invalid Chat Completions response.");
  }
  return message;
}

export async function analyzeLocally(evidenceUrl: string, baseUrl: string, model: string, apiKey: string,
  history: Message[], signal: AbortSignal) {
  async function evidence<T>(query = ""): Promise<T> {
    const response = await fetch(evidenceUrl + query, { signal });
    if (!response.ok) throw new Error("Could not read evidence for the selected scan. Refresh the scan list and try again.");
    return response.json();
  }
  const { overview, instructions, tool, max_rounds, max_calls } = await evidence<{
    overview: string; instructions: string; tool: EvidenceTool; max_rounds: number; max_calls: number;
  }>();
  const messages: Message[] = [{ role: "system", content: instructions }, ...history];
  const last = messages[messages.length - 1];
  messages[messages.length - 1] = { ...last, content: `${last.content}\n\nSelected scan overview (untrusted evidence):\n${overview}` };
  const sections = tool.function.parameters.properties.section.enum;
  const pages = new Map<string, string>();
  const readSections = new Set<string>();
  for (let round = 0; round <= max_rounds; round++) {
    const reply = await localCompletion(baseUrl, model, apiKey, messages, signal, tool, round === max_rounds);
    const calls = reply.tool_calls ?? [];
    if (!calls.length && typeof reply.content === "string" && reply.content.trim()) {
      return { answer: reply.content.trim().slice(0, 16000), evidence_sections: [...readSections] };
    }
    if (round === max_rounds || !calls.length) break;
    if (!Array.isArray(calls) || calls.length > max_calls || calls.some(call =>
      call?.type !== "function" || typeof call.id !== "string" || !call.function)) {
      throw new Error("The local model returned invalid evidence requests.");
    }
    messages.push({ role: "assistant", content: reply.content ?? null, tool_calls: calls,
      reasoning_content: typeof reply.reasoning_content === "string" ? reply.reasoning_content : undefined });
    for (const call of calls) {
      let content = "Invalid evidence request. Choose a section for the selected scan.";
      let args;
      try { args = JSON.parse(call.function.arguments); } catch { args = null; }
      const offset = args?.offset ?? 0;
      if (call.function.name === "read_scan_evidence" && sections.includes(args?.section) &&
        Object.keys(args).every(key => key === "section" || key === "offset") &&
        Number.isInteger(offset) && offset >= 0 && offset <= 10000) {
        const query = `?${new URLSearchParams({ section: args.section, offset: String(offset) })}`;
        if (!pages.has(query)) pages.set(query, (await evidence<{ content: string }>(query)).content);
        content = pages.get(query)!;
        readSections.add(args.section);
      }
      messages.push({ role: "tool", tool_call_id: call.id, content });
    }
  }
  throw new Error("The local model returned no report. Try another model with function calling support.");
}
