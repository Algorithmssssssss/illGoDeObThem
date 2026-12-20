import { useCallback, useEffect, useState } from "react";
import { IPA, listIpas } from "./api";
import { APK, listApks } from "./androidApi";
import { CompareSelection, PendingJump } from "./jump";
import NavRail, { type AppView } from "./components/NavRail";
import PlatformSwitch, { type Platform } from "./components/PlatformSwitch";
import WorkbenchPage from "./components/WorkbenchPage";
import ComparePage from "./components/ComparePage";
import DynamicPage from "./components/DynamicPage";
import ReflutterPage from "./components/ReflutterPage";
import McpDocsPage from "./components/McpDocsPage";
import AndroidWorkbenchPage from "./components/AndroidWorkbenchPage";
import AndroidComparePage from "./components/AndroidComparePage";

import WebDeObPage from "./components/WebDeObPage";
import IPhoneLogsPage from "./components/IPhoneLogsPage";
import AgentAnalysisPage from "./components/AgentAnalysisPage";

const SECTION_TITLE: Record<AppView, string> = {
  workbench: "Workbench",
  compare: "Compare scans",
  dynamic: "Dynamic analysis",
  reflutter: "reFlutter",
  docs: "MCP documentation",
};

const PLATFORM_STORAGE_KEY = "iosdeob.platform";

function loadStoredPlatform(): Platform {
  try {
    const stored = localStorage.getItem(PLATFORM_STORAGE_KEY);
    return stored === "android" || stored === "web" || stored === "agent" || stored === "logs" ? stored : "ios";
  } catch {
    return "ios";
  }
}

export default function App() {
  const [platform, setPlatform] = useState<Platform>(loadStoredPlatform);
  const [view, setView] = useState<AppView>("workbench");
  const [logsVisited, setLogsVisited] = useState(platform === "logs");

  const [ipas, setIpas] = useState<IPA[]>([]);
  const [selectedIpaId, setSelectedIpaId] = useState<string | null>(null);

  const [apks, setApks] = useState<APK[]>([]);
  const [selectedApkId, setSelectedApkId] = useState<string | null>(null);
  const [agentContext, setAgentContext] = useState<{ scanId: string | null } | null>(
    () => platform === "agent" ? { scanId: null } : null,
  );

  const [ipaCompare, setIpaCompare] = useState<CompareSelection>({ a: "", b: "" });
  const [apkCompare, setApkCompare] = useState<CompareSelection>({ a: "", b: "" });

  // Set by a Compare-page jump; the Workbench clears it once it has landed.
  const [pendingJump, setPendingJump] = useState<PendingJump | null>(null);

  const refreshIpas = useCallback(() => {
    listIpas().then(setIpas).catch(console.error);
  }, []);

  const refreshApks = useCallback(() => {
    listApks().then(setApks).catch(console.error);
  }, []);

  useEffect(() => {
    refreshIpas();
    refreshApks();
  }, [refreshIpas, refreshApks]);

  function changePlatform(next: Platform) {
    if (next === "logs") setLogsVisited(true);
    if (next === "agent" && !agentContext) {
      setAgentContext({ scanId: platform === "android" ? selectedApkId : platform === "ios" ? selectedIpaId : null });
    }
    setPlatform(next);
    try {
      localStorage.setItem(PLATFORM_STORAGE_KEY, next);
    } catch {
      // best-effort; per-viewer convenience only
    }
    if (next === "web" || (next === "android" && (view === "dynamic" || view === "docs"))) {
      setView("workbench");
    }
  }

  const [menuOpen, setMenuOpen] = useState(true);
  const [scansOpen, setScansOpen] = useState(true);
  const selectedIpa = ipas.find((i) => i.id === selectedIpaId) ?? null;
  const selectedApk = apks.find((a) => a.id === selectedApkId) ?? null;
  const isAgent = platform === "agent";
  const isFullWidth = isAgent || platform === "logs";
  const isMobile = platform === "ios" || platform === "android";

  return (
    <div className={menuOpen && !isFullWidth ? "shell" : "shell menu-closed"}>
      {!isFullWidth && <NavRail view={view} onChange={setView} platform={platform} />}

      <div className="frame">
        <div className="platform-bar">
          {!isFullWidth && <div className="layout-controls">
            <button aria-expanded={menuOpen} aria-label="Main menu" title={menuOpen ? "Hide main menu" : "Show main menu"} onClick={() => setMenuOpen(!menuOpen)}>☰</button>
            {isMobile && view === "workbench" && (
              <button aria-expanded={scansOpen} title={scansOpen ? "Hide scans" : "Show scans"} onClick={() => setScansOpen(!scansOpen)}>
                {scansOpen ? "‹ Scans" : "› Scans"}
              </button>
            )}
          </div>}
          <PlatformSwitch platform={platform} onChange={changePlatform} />
        </div>

        <div className="topbar">
          {platform === "ios" && view === "workbench" && selectedIpa ? (
            <div className="breadcrumb">
              <span className="section">Workbench</span>
              <span className="sep">/</span>
              <span className="scan mono">{selectedIpa.original_filename}</span>
              <span className={`pill pill-${selectedIpa.status}`}>{selectedIpa.status}</span>
            </div>
          ) : platform === "android" && view === "workbench" && selectedApk ? (
            <div className="breadcrumb">
              <span className="section">Workbench</span>
              <span className="sep">/</span>
              <span className="scan mono">{selectedApk.app_name || selectedApk.package_name || selectedApk.original_filename}</span>
              <span className={`pill pill-${selectedApk.status}`}>{selectedApk.status}</span>
            </div>
          ) : (
            <div className="breadcrumb">
              <span className="section">{isAgent ? "Agentic Analysis" : platform === "logs" ? "iPhone app console" : platform === "web" ? "WebDeOb" : SECTION_TITLE[view]}</span>
            </div>
          )}
        </div>

        <div className={scansOpen ? "body" : "body scans-closed"}>
          {agentContext && <AgentAnalysisPage active={isAgent} preferredScanId={agentContext.scanId} />}
          {platform === "web" && <WebDeObPage />}
          {logsVisited && <IPhoneLogsPage displayed={platform === "logs"} />}
          {platform === "ios" && view === "workbench" && (
            <WorkbenchPage
              ipas={ipas}
              selectedIpaId={selectedIpaId}
              onSelectIpa={setSelectedIpaId}
              onIpasChanged={refreshIpas}
              jumpTarget={pendingJump?.scanId === selectedIpaId ? pendingJump.target : null}
              onJumpDone={() => setPendingJump(null)}
            />
          )}
          {platform === "ios" && view === "compare" && (
            <ComparePage
              ipas={ipas}
              selection={ipaCompare}
              onSelectionChange={setIpaCompare}
              onJumpToScan={(id, target) => {
                setSelectedIpaId(id);
                setPendingJump({ scanId: id, target });
                setView("workbench");
              }}
            />
          )}
          {platform === "ios" && view === "dynamic" && <DynamicPage ipas={ipas} />}
          {platform === "ios" && view === "reflutter" && <ReflutterPage platform="ios" />}
          {platform === "ios" && view === "docs" && <McpDocsPage />}

          {platform === "android" && view === "workbench" && (
            <AndroidWorkbenchPage
              apks={apks}
              selectedApkId={selectedApkId}
              onSelectApk={setSelectedApkId}
              onApksChanged={refreshApks}
              jumpTarget={pendingJump?.scanId === selectedApkId ? pendingJump.target : null}
              onJumpDone={() => setPendingJump(null)}
            />
          )}
          {platform === "android" && view === "compare" && (
            <AndroidComparePage
              apks={apks}
              selection={apkCompare}
              onSelectionChange={setApkCompare}
              onJumpToScan={(id, target) => {
                setSelectedApkId(id);
                setPendingJump({ scanId: id, target });
                setView("workbench");
              }}
            />
          )}
          {platform === "android" && view === "reflutter" && <ReflutterPage platform="android" />}
        </div>
      </div>
    </div>
  );
}
