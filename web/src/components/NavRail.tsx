import type { Platform } from "./PlatformSwitch";

export type AppView = "workbench" | "compare" | "dynamic" | "reflutter" | "docs";

const IOS_SECTIONS: { id: AppView; icon: string; label: string }[] = [
  { id: "workbench", icon: "📦", label: "Workbench" },
  { id: "compare", icon: "⚖️", label: "Compare" },
  { id: "dynamic", icon: "🧬", label: "Dynamic" },
  { id: "reflutter", icon: "🦋", label: "reFlutter" },
];

const ANDROID_SECTIONS: { id: AppView; icon: string; label: string }[] = [
  { id: "workbench", icon: "📦", label: "Workbench" },
  { id: "compare", icon: "⚖️", label: "Compare" },
  { id: "reflutter", icon: "🦋", label: "reFlutter" },
];

export default function NavRail({
  view,
  onChange,
  platform,
}: {
  view: AppView;
  onChange: (v: AppView) => void;
  platform: Platform;
}) {
  const sections = platform === "web" ? IOS_SECTIONS.slice(0, 1)
    : platform === "android" ? ANDROID_SECTIONS : IOS_SECTIONS;

  return (
    <nav className="rail">
      <div className="rail-logo">🔎</div>
      <div className="rail-group">
        {sections.map((s) => (
          <button
            key={s.id}
            className={`rail-item ${view === s.id ? "active" : ""}`}
            onClick={() => onChange(s.id)}
            aria-label={s.label}
          >
            <span aria-hidden="true">{s.icon}</span>
            <span className="rail-label">{s.label}</span>
          </button>
        ))}
      </div>
      <div className="rail-spacer" />
      {platform === "ios" && (
        <div className="rail-bottom">
          <div className="rail-divider" />
          <button
            className={`rail-item ${view === "docs" ? "active" : ""}`}
            onClick={() => onChange("docs")}
            aria-label="Docs"
          >
            <span aria-hidden="true">📖</span>
            <span className="rail-label">Docs</span>
          </button>
        </div>
      )}
    </nav>
  );
}
