import Divider from "./Divider";
import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import {
  DisasmResult,
  FilePreview,
  FileTreeNode,
  FunctionEntry,
  IPA,
  Job,
  ObjCClass,
  PlistEntry,
  fileDownloadUrl,
  getClasses,
  getDisasm,
  getFilePreview,
  getFunctions,
  getJob,
  getPlists,
  getTree,
  jobSocketUrl,
  listJobs,
  reanalyzeIpa,
  requestDisasm,
  uploadIpa,
} from "../api";
import { WorkbenchTarget } from "../jump";
import UploadForm from "./UploadForm";
import FileTree, { flattenFiles } from "./FileTree";
import PlistViewer from "./PlistViewer";
import FileViewer from "./FileViewer";
import ClassBrowser from "./ClassBrowser";
import ClassHeaderView from "./ClassHeaderView";
import GlobalSearch from "./GlobalSearch";
import FunctionBrowser from "./FunctionBrowser";
import DisassemblyView from "./DisassemblyView";

type WorkspaceTab = "files" | "classes" | "functions" | "flutter";

const FLUTTER_APP = /^Payload\/[^/]+\.app\/Frameworks\/App\.framework\/App$/;

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export default function WorkbenchPage({
  ipas,
  selectedIpaId,
  onSelectIpa,
  onIpasChanged,
  onDeleteIpa,
  deletingCount,
  jumpTarget,
  onJumpDone,
}: {
  ipas: IPA[];
  selectedIpaId: string | null;
  onSelectIpa: (id: string | null) => void;
  onIpasChanged: () => void;
  onDeleteIpa: (id: string) => Promise<void>;
  deletingCount: number;
  jumpTarget: WorkbenchTarget | null;
  onJumpDone: () => void;
}) {
  const selectedIpa = ipas.find((i) => i.id === selectedIpaId) ?? null;
  const [job, setJob] = useState<Job | null>(null);
  const [tree, setTree] = useState<FileTreeNode[]>([]);
  const [plists, setPlists] = useState<PlistEntry[]>([]);
  const [selectedNode, setSelectedNode] = useState<FileTreeNode | null>(null);
  const [filePreview, setFilePreview] = useState<FilePreview | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [tab, setTab] = useState<WorkspaceTab>("files");
  const [classes, setClasses] = useState<ObjCClass[]>([]);
  const [classWarnings, setClassWarnings] = useState<string[]>([]);
  const [selectedClass, setSelectedClass] = useState<ObjCClass | null>(null);
  const [functions, setFunctions] = useState<FunctionEntry[]>([]);
  const [flutterIndexJob, setFlutterIndexJob] = useState<Job | null>(null);
  const [flutterIndexError, setFlutterIndexError] = useState<string | null>(null);
  const [reindexingFlutter, setReindexingFlutter] = useState(false);
  const flutterIndexRequest = useRef<AbortController | null>(null);
  const [selectedFunctionAddress, setSelectedFunctionAddress] = useState<number | null>(null);
  const [disasmResult, setDisasmResult] = useState<DisasmResult | null>(null);
  const [disasmRevision, setDisasmRevision] = useState(0);
  const [disasmLoading, setDisasmLoading] = useState(false);
  const [disasmError, setDisasmError] = useState<string | null>(null);
  const [disasmProgress, setDisasmProgress] = useState<Job | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  const loadResults = useCallback((ipaId: string, signal: AbortSignal) => Promise.all([
    getTree(ipaId).then((result) => { if (!signal.aborted) setTree(result); }).catch(console.error),
    getPlists(ipaId).then((result) => { if (!signal.aborted) setPlists(result); }).catch(console.error),
    getClasses(ipaId)
      .then((r) => {
        if (signal.aborted) return;
        setClasses(r.classes);
        setClassWarnings(r.warnings);
      })
      .catch(console.error),
    getFunctions(ipaId).then((result) => { if (!signal.aborted) setFunctions(result); }).catch(console.error),
  ]), []);

  useEffect(() => {
    if (!selectedIpaId) return;
    setTree([]);
    setPlists([]);
    setSelectedNode(null);
    setFilePreview(null);
    setClasses([]);
    setClassWarnings([]);
    setSelectedClass(null);
    setFunctions([]);
    setFlutterIndexJob(null);
    setFlutterIndexError(null);
    setReindexingFlutter(false);
    setSelectedFunctionAddress(null);
    setDisasmResult(null);
    setDisasmError(null);
    setTab("files");

    const controller = new AbortController();
    const signal = controller.signal;

    async function init() {
      const ipa = ipas.find((i) => i.id === selectedIpaId) ?? null;

      if (ipa?.status === "ready") {
        loadResults(selectedIpaId!, signal);
        return;
      }

      const jobs = await listJobs(selectedIpaId!);
      const latest = jobs[jobs.length - 1];
      if (!latest || signal.aborted) return;
      setJob(latest);

      if (latest.status === "done") {
        loadResults(selectedIpaId!, signal);
        return;
      }

      const ws = new WebSocket(jobSocketUrl(latest.id));
      wsRef.current = ws;
      ws.onmessage = (evt) => {
        const payload = JSON.parse(evt.data);
        setJob((prev) => (prev ? { ...prev, ...payload } : prev));
        if (payload.status === "done") {
          loadResults(selectedIpaId!, signal);
          onIpasChanged();
          ws.close();
        } else if (payload.status === "failed") {
          onIpasChanged();
          ws.close();
        }
      };
      ws.onerror = () => {
        const poll = setInterval(async () => {
          const j = await getJob(latest.id);
          setJob(j);
          if (j.status === "done" || j.status === "failed") {
            clearInterval(poll);
            loadResults(selectedIpaId!, signal);
            onIpasChanged();
          }
        }, 2000);
      };
    }

    init();

    return () => {
      controller.abort();
      flutterIndexRequest.current?.abort();
      flutterIndexRequest.current = null;
      wsRef.current?.close();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedIpaId]);

  const infoPlist = plists.find((p) => p.kind === "info");
  const entitlements = plists.find((p) => p.kind === "entitlements");
  const selectedKnownPlist = selectedNode && plists.find((p) => p.node_path === selectedNode.path);
  const flutterFunctions = useMemo(() => functions.filter((fn) => fn.source === "flutter"), [functions]);
  const nativeFunctions = useMemo(() => functions.filter((fn) => fn.source !== "flutter"), [functions]);
  const flutterFramework = useMemo(() => {
    const files = new Set(flattenFiles(tree).filter((node) => node.kind === "file").map((node) => node.path));
    return [...files].find((path) => FLUTTER_APP.test(path)
      && files.has(path.replace(/App\.framework\/App$/, "Flutter.framework/Flutter")));
  }, [tree]);

  useEffect(() => {
    setFilePreview(null);
    setPreviewError(null);
    if (!selectedIpaId || !selectedNode || selectedNode.kind !== "file" || selectedKnownPlist) {
      return;
    }
    let cancelled = false;
    setPreviewLoading(true);
    getFilePreview(selectedIpaId, selectedNode.path)
      .then((preview) => {
        if (!cancelled) setFilePreview(preview);
      })
      .catch((e) => {
        if (!cancelled) setPreviewError((e as Error).message);
      })
      .finally(() => {
        if (!cancelled) setPreviewLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedIpaId, selectedNode, selectedKnownPlist]);

  useEffect(() => {
    setDisasmResult(null);
    setDisasmError(null);
    setDisasmProgress(null);
    setDisasmLoading(false);
    if (!selectedIpaId || selectedFunctionAddress == null) return;

    const ipaId = selectedIpaId;
    const address = selectedFunctionAddress;
    let cancelled = false;
    setDisasmLoading(true);

    async function run() {
      try {
        const response = await requestDisasm(ipaId, address);
        if (cancelled) return;
        if (response.cached && response.result) {
          setDisasmResult(response.result);
          return;
        }

        const jobId = response.job_id;
        if (!jobId) throw new Error("Disassembly request did not return a job.");
        const deadline = Date.now() + 15 * 60 * 1000;
        while (!cancelled) {
          const status = await getJob(jobId);
          if (cancelled) return;
          setDisasmProgress(status);
          if (status.status === "failed") throw new Error(status.error_message || status.message || "Disassembly failed.");
          if (status.status === "done") {
            const result = await getDisasm(ipaId, address);
            if (!cancelled) setDisasmResult(result);
            return;
          }
          if (Date.now() >= deadline) throw new Error("Disassembly is still running. Try opening the function again.");
          await new Promise((resolve) => setTimeout(resolve, 1500));
        }
      } catch (error) {
        if (!cancelled) setDisasmError((error as Error).message);
      } finally {
        if (!cancelled) setDisasmLoading(false);
      }
    }

    void run();
    return () => { cancelled = true; };
  }, [selectedIpaId, selectedFunctionAddress, disasmRevision]);

  function jumpToAddress(address: number) {
    const target = functions.find((fn) => fn.address === address);
    setTab(target?.source === "flutter" || (!target && tab === "flutter") ? "flutter" : "functions");
    setSelectedFunctionAddress(address);
  }

  function openFunctions(next: "functions" | "flutter") {
    if (tab !== next) setSelectedFunctionAddress(null);
    setTab(next);
  }

  async function reindexFlutter() {
    if (!selectedIpaId || flutterIndexRequest.current) return;
    const controller = new AbortController();
    const signal = controller.signal;
    flutterIndexRequest.current = controller;
    setFlutterIndexError(null);
    setReindexingFlutter(true);
    try {
      let current = await reanalyzeIpa(selectedIpaId);
      const deadline = Date.now() + 15 * 60 * 1000;
      while (!signal.aborted) {
        setFlutterIndexJob(current);
        if (current.status === "done") {
          await loadResults(selectedIpaId, signal);
          if (!signal.aborted) onIpasChanged();
          break;
        }
        if (current.status === "failed") throw new Error(current.error_message || "Re-analysis failed.");
        if (Date.now() >= deadline) throw new Error("Re-analysis is still running. Reopen the scan to check for updated results.");
        await new Promise((resolve) => setTimeout(resolve, 1500));
        if (!signal.aborted) current = await getJob(current.id);
      }
    } catch (error) {
      if (!signal.aborted) setFlutterIndexError((error as Error).message);
    } finally {
      if (!signal.aborted) {
        flutterIndexRequest.current = null;
        setReindexingFlutter(false);
      }
    }
  }

  // A jump from the Compare page arrives before this scan's data does (the
  // page mounts fresh on the view switch), so wait for the list the target
  // lives in, then open it exactly as a click on that row would.
  useEffect(() => {
    if (!jumpTarget) return;
    if (jumpTarget.kind === "file") {
      if (tree.length === 0) return;
      const node = flattenFiles(tree).find((n) => n.path === jumpTarget.path);
      if (node) {
        setTab("files");
        setSelectedNode(node);
      }
    } else if (jumpTarget.kind === "class") {
      if (classes.length === 0) return;
      const cls = classes.find((c) => c.name === jumpTarget.name);
      if (cls) {
        setTab("classes");
        setSelectedClass(cls);
      }
    } else {
      if (functions.length === 0) return;
      const fn = functions.find((f) => f.name === jumpTarget.name);
      if (fn) jumpToAddress(fn.address);
    }
    onJumpDone();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jumpTarget, tree, classes, functions]);

  async function handleDeleteIpa(ipa: IPA, e: MouseEvent) {
    e.stopPropagation();
    if (!window.confirm(`Delete "${ipa.original_filename}", its uploaded app file, and all of its analysis data? This can't be undone.`)) {
      return;
    }
    try {
      await onDeleteIpa(ipa.id);
    } catch (e) {
      window.alert(`Failed to delete: ${(e as Error).message}`);
    }
  }

  return (
    <>
      <aside className="scan-sidebar">
        <UploadForm
          accept=".ipa"
          label="Drop an .ipa"
          uploadFn={uploadIpa}
          onUploaded={(ipa) => {
            onIpasChanged();
            onSelectIpa(ipa.id);
          }}
        />
        <div className="scan-list-label">Scans</div>
        <div className="ipa-list">
          {ipas.map((ipa) => (
            <div
              key={ipa.id}
              className={`ipa-row ${selectedIpaId === ipa.id ? "selected" : ""}`}
              onClick={() => onSelectIpa(ipa.id)}
            >
              <div className="ipa-row-main">
                <div className="ipa-name" title={ipa.original_filename}>
                  {ipa.original_filename}
                </div>
                <div className="ipa-sub">{formatSize(ipa.size_bytes)}</div>
              </div>
              <span className={`pill pill-${ipa.status}`}>{ipa.status}</span>
              <button
                className="ipa-delete-btn"
                title="Delete this scan"
                onClick={(e) => handleDeleteIpa(ipa, e)}
              >
                🗑
              </button>
            </div>
          ))}
          {deletingCount > 0 && (
            <div className="empty-hint small" role="status">
              {deletingCount === 1 ? "Deleting scan…" : `Deleting ${deletingCount} scans…`}
            </div>
          )}
          {ipas.length === 0 && deletingCount === 0 && <div className="empty-hint small">No scans yet.</div>}
        </div>
      </aside>
      <Divider kind="scan" />

      <div className="content">
        {!selectedIpaId && (
          <div className="empty-state">
            <div className="empty-state-icon">📦</div>
            <div>Upload an .ipa to get started.</div>
          </div>
        )}

        {selectedIpaId && selectedIpa?.status !== "ready" && (
          <div className="job-status">
            <div className="job-status-label">
              Status: <span className={`pill pill-${selectedIpa?.status ?? job?.status}`}>{selectedIpa?.status ?? job?.status}</span>
            </div>
            {job && (
              <>
                <div className="progress-bar-outer">
                  <div className="progress-bar-inner" style={{ width: `${job.progress_pct}%` }} />
                </div>
                <div className="job-message">{job.message}</div>
                {job.error_message && <div className="error-text">{job.error_message}</div>}
              </>
            )}
          </div>
        )}

        {selectedIpaId && selectedIpa?.status === "ready" && (
          <>
            <div className="workbench-toolbar">
              <div className="tab-bar">
                <button className={`tab-btn ${tab === "files" ? "active" : ""}`} onClick={() => setTab("files")}>
                  Files
                </button>
                <button className={`tab-btn ${tab === "classes" ? "active" : ""}`} onClick={() => setTab("classes")}>
                  Classes {classes.length > 0 && <span className="tab-count">{classes.length}</span>}
                </button>
                <button className={`tab-btn ${tab === "functions" ? "active" : ""}`} onClick={() => openFunctions("functions")}>
                  Functions {nativeFunctions.length > 0 && <span className="tab-count">{nativeFunctions.length}</span>}
                </button>
                {(flutterFramework || flutterFunctions.length > 0) && (
                  <button className={`tab-btn ${tab === "flutter" ? "active" : ""}`} onClick={() => openFunctions("flutter")}>
                    Flutter Functions {flutterFunctions.length > 0 && <span className="tab-count">{flutterFunctions.length}</span>}
                  </button>
                )}
              </div>
              <GlobalSearch
                tree={tree}
                classes={classes}
                onSelectFile={(node) => {
                  setTab("files");
                  setSelectedNode(node);
                }}
                onSelectClass={(cls) => {
                  setTab("classes");
                  setSelectedClass(cls);
                }}
              />
            </div>

            {tab === "files" && (
              <div className="workspace">
                <div className="panel tree-panel">
                  <div className="panel-heading">Bundle contents</div>
                  <FileTree nodes={tree} onSelect={setSelectedNode} selectedPath={selectedNode?.path ?? null} />
                </div>
                <Divider kind="browser" />
                <div className="panel detail-panel">
                  {!selectedNode && infoPlist && <PlistViewer title="Info.plist" data={infoPlist.parsed} />}
                  {!selectedNode && !infoPlist && (
                    <div className="empty-state">
                      <div className="empty-state-icon">📄</div>
                      <div>Select a file in the tree to inspect it.</div>
                    </div>
                  )}
                  {!selectedNode && entitlements && (
                    <PlistViewer title="Entitlements" data={entitlements.parsed} />
                  )}

                  {selectedNode && selectedKnownPlist && (
                    <PlistViewer
                      title={`${selectedKnownPlist.kind} · ${selectedNode.name}`}
                      data={selectedKnownPlist.parsed}
                    />
                  )}

                  {selectedNode && !selectedKnownPlist && selectedNode.kind === "dir" && (
                    <div className="file-detail">
                      <h3>{selectedNode.name}</h3>
                      <div className="muted">Directory · {selectedNode.children.length} item(s)</div>
                    </div>
                  )}

                  {selectedNode && !selectedKnownPlist && selectedNode.kind === "file" && (
                    <>
                      {previewLoading && <div className="empty-hint">Loading…</div>}
                      {previewError && <div className="error-text">{previewError}</div>}
                      {filePreview && (
                        <FileViewer
                          title={selectedNode.name}
                          preview={filePreview}
                          downloadUrl={fileDownloadUrl(selectedIpaId, selectedNode.path)}
                        />
                      )}
                      {selectedNode.is_main_binary && (
                        <div className="badge badge-clickable" onClick={() => openFunctions("functions")}>
                          Main executable — browse its functions →
                        </div>
                      )}
                      {selectedNode.path === flutterFramework && (
                        <button className="btn" type="button" onClick={() => openFunctions("flutter")}>Browse Flutter Functions</button>
                      )}
                    </>
                  )}
                </div>
              </div>
            )}

            {tab === "classes" && (
              <div className="workspace">
                <div className="panel tree-panel">
                  <ClassBrowser classes={classes} selected={selectedClass?.name ?? null} onSelect={setSelectedClass} />
                </div>
                <Divider kind="browser" />
                <div className="panel detail-panel">
                  {classWarnings.length > 0 && (
                    <div className="notice">{classWarnings.join(" ")}</div>
                  )}
                  {selectedClass ? (
                    <ClassHeaderView cls={selectedClass} onJumpToAddress={jumpToAddress} />
                  ) : (
                    <div className="empty-state">
                      <div className="empty-state-icon">{classes.length === 0 ? "🚫" : "🏛️"}</div>
                      <div>
                        {classes.length === 0
                          ? "No Objective-C classes found (Swift-only binary, or a binary this parser couldn't read)."
                          : "Select a class to view its interface."}
                      </div>
                    </div>
                  )}
                </div>
              </div>
            )}

            {tab === "flutter" && flutterFunctions.length === 0 && (
              <div className="empty-state">
                <div>{reindexingFlutter ? flutterIndexJob?.message || "Indexing Flutter functions…" : "This scan has no Flutter function index."}</div>
                {!reindexingFlutter && classWarnings.filter((warning) => warning.includes("Flutter")).map((warning) => (
                  <div className="notice" key={warning}>{warning}</div>
                ))}
                {flutterIndexError && <div className="error-text" role="alert">{flutterIndexError}</div>}
                <button className="btn" type="button" disabled={reindexingFlutter} onClick={() => void reindexFlutter()}>
                  Re-analyze scan
                </button>
              </div>
            )}

            {(tab === "functions" || (tab === "flutter" && flutterFunctions.length > 0)) && (
              <div className="workspace">
                <div className="panel tree-panel">
                  <FunctionBrowser
                    key={`${selectedIpaId}:${tab}`}
                    scanId={selectedIpaId}
                    onImported={(updated) => {
                      setFunctions(updated);
                      if (selectedFunctionAddress != null) setDisasmRevision((value) => value + 1);
                    }}
                    functions={tab === "flutter" ? flutterFunctions : nativeFunctions}
                    flutterOnly={tab === "flutter"}
                    selectedAddress={selectedFunctionAddress}
                    onSelect={(fn) => setSelectedFunctionAddress(fn.address)}
                  />
                </div>
                <Divider kind="browser" />
                <div className="panel detail-panel">
                  {selectedFunctionAddress == null && (
                    <div className="empty-state">
                      <div className="empty-state-icon">ƒ</div>
                      <div>{tab === "flutter" ? "Select a Flutter function to disassemble it." : "Select a function to disassemble it."}</div>
                    </div>
                  )}
                  {selectedFunctionAddress != null && disasmLoading && (
                    <div className="job-status">
                      <div className="job-status-label">Disassembling…</div>
                      {disasmProgress && (
                        <div className="progress-bar-outer">
                          <div className="progress-bar-inner" style={{ width: `${disasmProgress.progress_pct}%` }} />
                        </div>
                      )}
                    </div>
                  )}
                  {disasmError && (
                    <div className="empty-state">
                      <div className="error-text" role="alert">{disasmError}</div>
                      <button className="btn" type="button" onClick={() => setDisasmRevision((value) => value + 1)}>Retry</button>
                    </div>
                  )}
                  {disasmResult && !disasmLoading && (
                    <DisassemblyView key={disasmResult.address} result={disasmResult} onJumpTo={jumpToAddress} flutter={tab === "flutter"} />
                  )}
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </>
  );
}
