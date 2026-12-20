export type Platform = "ios" | "android" | "web" | "agent" | "logs";

const platforms: { id: Platform; icon: string; label: string }[] = [
  { id: "android", icon: "🤖", label: "AndroidDeOb" },
  { id: "ios", icon: "🍎", label: "iOSDeOb" },
  { id: "web", icon: "🌐", label: "WebDeOb" },
  { id: "logs", icon: "▤", label: "iOS Logs" },
  { id: "agent", icon: "✦", label: "Agentic Analysis" },
];

export default function PlatformSwitch({
  platform,
  onChange,
}: {
  platform: Platform;
  onChange: (p: Platform) => void;
}) {
  return (
    <div className="platform-switch" role="group" aria-label="Analysis tools">
      {platforms.map(({ id, icon, label }) => (
        <button
          key={id}
          className={`platform-switch-btn ${platform === id ? "active" : ""}`}
          aria-pressed={platform === id}
          onClick={() => onChange(id)}
        >
          <span aria-hidden="true">{icon} </span>{label}
        </button>
      ))}
    </div>
  );
}
