import { useEffect, useState } from "react";
import { DisasmResult, FunctionEntry } from "../api";
import { androidFlutter } from "../androidApi";
import DisassemblyView from "./DisassemblyView";
import Divider from "./Divider";
import FunctionBrowser from "./FunctionBrowser";

export default function AndroidFlutterFunctions({ apkId, libraries }: { apkId: string; libraries: string[] }) {
  const [member, setMember] = useState(libraries[0]);
  return (
    <LibraryFunctions key={member} apkId={apkId} member={member}>
      <select className="search-input flutter-library" aria-label="Flutter library" value={member}
        onChange={e => setMember(e.target.value)}>
        {libraries.map(path => <option key={path} value={path}>{path}</option>)}
      </select>
    </LibraryFunctions>
  );
}

function LibraryFunctions({ apkId, member, children }: {
  apkId: string; member: string; children: React.ReactNode;
}) {
  const [functions, setFunctions] = useState<FunctionEntry[]>([]);
  const [address, setAddress] = useState<number | null>(null);
  const [detail, setDetail] = useState<DisasmResult | null>(null);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    setError("");
    setDetail(null);
    const request = address === null
      ? androidFlutter<FunctionEntry[]>(apkId, member, null, signal, attempt > 0).then(setFunctions)
      : androidFlutter<DisasmResult>(apkId, member, address, signal, attempt > 0).then(setDetail);
    request.catch(err => {
      if (!signal.aborted) setError(err.message);
    });
    return () => controller.abort();
  }, [apkId, member, address, attempt]);

  function select(next: number) {
    setAttempt(0);
    setAddress(next);
  }

  return (
    <div className="workspace">
      <div className="panel tree-panel">
        {children}
        {functions.length > 0 && <>

          <FunctionBrowser functions={functions} selectedAddress={address} onSelect={fn => select(fn.address)}
            scanId={apkId} androidLibrary={member}
            onImported={updated => {
              setFunctions(updated);
              if (address !== null) setAttempt(value => value + 1);
            }} />
        </>}
      </div>
      <Divider kind="browser" />
      <div className="panel detail-panel">
        {error ? (
          <div className="empty-state">
            <div className="error-text">{error}</div>
            <button className="btn" onClick={() => setAttempt(value => value + 1)}>Retry</button>
          </div>
        ) : detail ? (
          <DisassemblyView key={detail.address} result={detail} onJumpTo={select} flutter />
        ) : (
          <div className="empty-state">
            {!functions.length ? "Reading Dart instruction tables…" : address === null
              ? "Select a Flutter function to disassemble it." : "Disassembling…"}
          </div>
        )}
      </div>
    </div>
  );
}
