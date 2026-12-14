import { useRef } from "react";

type Kind = "scan" | "browser" | "config" | "comparison";

export default function Divider({ kind, index = 0 }: { kind: Kind; index?: number }) {
  const lastX = useRef(0);

  function resize(handle: HTMLElement, delta: number) {
    const parent = handle.parentElement!;
    const left = handle.previousElementSibling as HTMLElement;
    const right = handle.nextElementSibling as HTMLElement;
    const width = left.getBoundingClientRect().width;
    const total = width + right.getBoundingClientRect().width;
    const minimum = Math.min(kind === "config" ? 260 : 160, total / 2);
    const maximum = total - Math.min(kind === "scan" ? 400 : 200, total / 2);
    const next = Math.max(minimum, Math.min(maximum, width + delta));

    if (kind === "comparison") {
      const columns = Array.from(parent.querySelectorAll(":scope > .diff-col:not(.diff-col-wide)"));
      const sizes = columns.map(column => column.getBoundingClientRect().width);
      sizes[index] = next;
      sizes[index + 1] = total - next;
      parent.style.setProperty("--columns", sizes.map(size => `minmax(0, ${size}fr)`).join(" 14px "));
    } else {
      parent.style.setProperty("--pane-width", `${next}px`);
    }
    return next - width;
  }

  function reset(handle: HTMLElement) {
    handle.parentElement!.style.removeProperty(kind === "comparison" ? "--columns" : "--pane-width");
  }

  const label = `Resize ${kind} column`;
  return (
    <div
      className={`divider divider-${kind}`}
      role="separator"
      aria-orientation="vertical"
      aria-label={label}
      title={`${label} · Drag or use arrow keys · Double-click to reset`}
      tabIndex={0}
      onPointerDown={event => {
        if (event.button !== 0) return;
        event.currentTarget.setPointerCapture(event.pointerId);
        lastX.current = event.clientX;
      }}
      onPointerMove={event => {
        if (!event.currentTarget.hasPointerCapture(event.pointerId)) return;
        lastX.current += resize(event.currentTarget, event.clientX - lastX.current);
      }}
      onDoubleClick={event => reset(event.currentTarget)}
      onKeyDown={event => {
        if (event.key === "Home") reset(event.currentTarget);
        else if (event.key === "ArrowLeft" || event.key === "ArrowRight") {
          resize(event.currentTarget, event.key === "ArrowLeft" ? -20 : 20);
        } else return;
        event.preventDefault();
      }}
    />
  );
}
