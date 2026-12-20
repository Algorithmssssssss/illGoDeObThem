import { useEffect, useMemo, useRef, useState } from "react";
import { FunctionEntry, getFunctions, importFlutterNames } from "../api";
import { androidFlutter } from "../androidApi";
import { useRevealSelected } from "./useRevealSelected";

const PAGE_SIZE = 250;

function namedFlutter(fn: FunctionEntry) {
  return fn.source === "flutter" && !/^Flutter (VM )?sub_[0-9a-f]+$/i.test(fn.name);
}

function FunctionLabel({ fn, query }: { fn: FunctionEntry; query: string }) {
  if (!namedFlutter(fn)) return <span className="class-name">{fn.name}</span>;
  const q = query.trim().toLowerCase();
  const label = fn.name.toLowerCase().includes(q) ? fn.name
    : fn.aliases?.find(alias => alias.toLowerCase().includes(q)) ?? fn.name;
  const separator = label.indexOf("::");
  return (
    <span className="dart-function-name" title={[fn.name, ...(fn.aliases ?? [])].join("\n")}>
      <span className="class-name">{separator < 0 ? label : label.slice(separator + 2)}</span>
      {separator >= 0 && <small>{label.slice(0, separator)}</small>}
    </span>
  );
}

export default function FunctionBrowser({
  scanId, functions, selectedAddress, onSelect, onImported, androidLibrary, flutterOnly = false,
}: {
  scanId: string;
  androidLibrary?: string;
  flutterOnly?: boolean;
  functions: FunctionEntry[];
  selectedAddress: number | null;
  onSelect: (fn: FunctionEntry) => void;
  onImported: (functions: FunctionEntry[]) => void;
}) {
  const [query, setQuery] = useState("");
  const [scope, setScope] = useState("all");
  const [page, setPage] = useState(0);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const listRef = useRevealSelected<HTMLDivElement>(`${selectedAddress}:${page}`);
  const flutter = useMemo(() => functions.filter(fn => fn.source === "flutter"), [functions]);
  const namedCount = useMemo(() => flutter.filter(namedFlutter).length, [flutter]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return functions.filter(fn => {
      if (scope === "named" && !namedFlutter(fn)) return false;
      if (scope === "flutter" && fn.source !== "flutter") return false;
      if (scope === "native" && fn.source === "flutter") return false;
      return !q || fn.name.toLowerCase().includes(q) || fn.aliases?.some(alias => alias.toLowerCase().includes(q))
        || `0x${fn.address.toString(16)}`.includes(q);
    });
  }, [functions, query, scope]);

  useEffect(() => {
    const index = filtered.findIndex(fn => fn.address === selectedAddress);
    setPage(index < 0 ? 0 : Math.floor(index / PAGE_SIZE));
  }, [filtered, selectedAddress]);

  function changePage(next: number) {
    setPage(next);
    listRef.current?.scrollTo(0, 0);
  }

  async function importNames(file: File) {
    setBusy(true);
    try {
      const result = await importFlutterNames(scanId, file, androidLibrary);
      const updated = androidLibrary
        ? await androidFlutter<FunctionEntry[]>(scanId, androidLibrary, null, new AbortController().signal)
        : await getFunctions(scanId);
      if (input.current) onImported(updated);
      setNotice(`Matched ${result.matched} of ${result.offsets} offsets.`);
    } catch (error) {
      setNotice((error as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function exportFlutter() {
    const entries = androidLibrary ? flutter.map(fn => ({ ...fn, library: androidLibrary })) : flutter;
    const url = URL.createObjectURL(new Blob([JSON.stringify(entries, null, 2)], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    const exportId = androidLibrary ? `${scanId}-${androidLibrary.split("/").join("-")}` : scanId;
    link.download = `${exportId}-flutter-functions.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="class-browser">
      {flutter.length > 0 && (
        <>
          <select className="search-input" aria-label="Function source" value={scope} onChange={e => setScope(e.target.value)}>
            <option value="all">All functions ({functions.length.toLocaleString()})</option>
            <option value="named">Named Flutter functions ({namedCount.toLocaleString()})</option>
            {!androidLibrary && !flutterOnly && <option value="flutter">Flutter · App.framework ({flutter.length})</option>}
            {!androidLibrary && !flutterOnly && <option value="native">Main executable ({functions.length - flutter.length})</option>}
          </select>
          <div className="function-actions">
            <button className="btn" onClick={exportFlutter}>Export Flutter JSON</button>
            <button className="btn" disabled={busy} onClick={() => input.current?.click()}
              title="Match framework offsets from the same build">Import dump.dart</button>
            <input type="file" hidden ref={input} accept=".dart,.txt" onChange={event => {
              const file = event.target.files?.[0];
              event.target.value = "";
              if (file) void importNames(file);
            }} />
          </div>
          {notice && <div className="notice" role="status">{notice}</div>}
        </>
      )}
      <input className="search-input" placeholder="Search name or hex address…" value={query}
        onChange={e => setQuery(e.target.value)} />
      <div className="class-list" ref={listRef}>
        {filtered.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE).map(fn => (
          <div key={fn.address} title={`${fn.name} · 0x${fn.address.toString(16)}`}
            className={`class-row ${selectedAddress === fn.address ? "selected" : ""}`}
            onClick={() => onSelect(fn)}>
            <span className="class-icon">
              {fn.source === "flutter" ? "Dart" : fn.source === "objc_method" ? (fn.is_class_method ? "+" : "−") : "ƒ"}
            </span>
            <FunctionLabel fn={fn} query={query} />
          </div>
        ))}
        {!filtered.length && <div className="empty-hint">No matches.</div>}
      </div>
      {filtered.length > PAGE_SIZE && (
        <div className="function-actions">
          <button className="btn" disabled={!page} onClick={() => changePage(page - 1)}>Previous</button>
          <span>{page + 1} / {Math.ceil(filtered.length / PAGE_SIZE)}</span>
          <button className="btn" disabled={(page + 1) * PAGE_SIZE >= filtered.length} onClick={() => changePage(page + 1)}>Next</button>
        </div>
      )}
    </div>
  );
}
