// Only normalized media types and numeric lengths are retained as header values.
const mediaTypes = new Set([
  "application/json", "application/problem+json", "application/graphql+json",
  "application/x-www-form-urlencoded", "multipart/form-data", "application/octet-stream",
  "text/plain", "text/html", "text/event-stream", "application/xml", "text/xml",
]);

export function maskedHeaders(headers = {}) {
  const output = new Map();
  for (const [key, value] of Object.entries(headers)) {
    const name = key.toLowerCase();
    if (!/^[a-z0-9-]{1,64}$/.test(name)) continue;
    const essence = String(value).split(";", 1)[0].trim().toLowerCase();
    const safe = (name === "content-type" && mediaTypes.has(essence))
      || (name === "content-length" && /^\d{1,12}$/.test(essence));
    output.set(name, safe ? essence : null);
    if (output.size === 64) break;
  }
  return Object.fromEntries(output);
}

export function publicPath(path) {
  const marker = /^(?:access[-_]?token|refresh[-_]?token|password|credentials?|api[-_]?key|secret|session[-_]?id|token)$/i;
  return path.split("/").map((part, index, parts) => {
    let segment;
    let previous;
    try {
      segment = decodeURIComponent(part);
      previous = decodeURIComponent(parts[index - 1] ?? "");
    } catch {
      return part ? "[masked]" : "";
    }
    if (segment && (marker.test(previous) || /^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(segment)
        || /^[^.]+\.[^.]+\.[^.]+$/.test(segment) && segment.startsWith("eyJ")
        || /^[A-Za-z0-9_+=.%~-]{24,}$/.test(segment) && /\d/.test(segment))) return "[masked]";
    return part;
  }).join("/");
}

export function queryCount(value) {
  return Math.min(1000, [...new URL(value).searchParams].length);
}

export const maxJsonBytes = 16 * 1024;
const secretKey = /password|passwd|passphrase|credential|token|cookie|secret|authorization|api[-_]?key|private[-_]?key|session[-_]?id/i;

export function jsonMediaType(value) {
  return typeof value === "string" && /(?:\/|\+)json\s*(?:;|$)/i.test(value);
}

export function jsonPreview(text, base64 = false) {
  if (typeof text !== "string" || text.length > maxJsonBytes) return undefined;
  try {
    const decoded = base64 ? new TextDecoder().decode(Uint8Array.from(atob(text), c => c.charCodeAt(0))) : text;
    if (new TextEncoder().encode(decoded).length > maxJsonBytes) return undefined;
    let remaining = 100;
    function mask(value, depth = 0) {
      if (--remaining < 0 || depth > 6) return "[truncated]";
      if (value === null || typeof value === "boolean") return value;
      if (Array.isArray(value)) return value.slice(0, 24).map(item => mask(item, depth + 1));
      if (typeof value !== "object") return "[masked]";
      return Object.fromEntries(Object.entries(value).slice(0, 24).map(([key, item], index) => {
        const safe = /^[A-Za-z_][A-Za-z0-9_.-]{0,39}$/.test(key) && !/\d{5,}/.test(key);
        return [safe ? key : `[masked key ${index + 1}]`, safe && !secretKey.test(key)
          ? mask(item, depth + 1) : "[masked]"];
      }));
    }
    return { value: mask(JSON.parse(decoded)) };
  } catch {
    return undefined;
  }
}
