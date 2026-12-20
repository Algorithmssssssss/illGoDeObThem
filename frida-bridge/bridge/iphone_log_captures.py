"""Timed, bundle-scoped USB log captures for the host MCP client."""

import json
import os
import re
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .iphone_logs import application_info, devices, syslog_events, validate_device
from .iphone_crash_cache import list_reports, read_report

CAPTURE_DIR = Path(os.environ.get("IPHONE_LOG_CAPTURE_DIR", Path(__file__).resolve().parents[1] / ".iphone-log-captures"))
MAX_CAPTURE_BYTES = 24 * 1024 * 1024
MAX_RESPONSE_CHARS = 45_000
ISSUE_PATTERN = re.compile(r"\b(error|fault|fatal|crash(?:ed)?|exception|abort(?:ed)?|sigabrt|sigsegv|jetsam|watchdog|terminated|termination|denied|failed)\b", re.I)
BUNDLE_PATTERN = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+")
ACTIVE = {}
ACTIVE_LOCK = threading.Lock()


def now():
    return datetime.now(timezone.utc).isoformat()


def bundle_id(value):
    if not isinstance(value, str) or len(value) > 255 or not BUNDLE_PATTERN.fullmatch(value):
        raise ValueError("Enter a valid iOS app bundle ID, such as com.example.app.")
    return value


def identity_pattern(values):
    return re.compile(r"(?<![\w.-])(?:" + "|".join(re.escape(value) for value in values) + r")(?![\w.-])", re.I)


def matching_rows(lines, bundle, names, pids):
    """Match retrospectively so messages emitted before Frida resolves the app survive."""
    explicit = identity_pattern([bundle])
    # RunningBoard/FrontBoard identify an application's PID in app<bundle>:pid.
    lifecycle = re.compile(r"app(?:lication)?<" + re.escape(bundle) + r"(?=[^\w.-]|>)(?:[^>]*?)>:(\d+)", re.I)
    discovered_pids = set(pids)
    for line in lines:
        discovered_pids.update(int(pid) for pid in lifecycle.findall(line))
    # An installed executable name alone may be shared by unrelated apps
    # (for example Flutter's Runner). Require an observed app PID before
    # using name-only context matches.
    executables = identity_pattern(names) if names and discovered_pids else None
    header_pid = re.compile(r"\[(\d+)\](?=\s|:)")
    pid_reference = re.compile(r"\b(?:pid\s*[=:]?\s*|process\s+)(" + "|".join(map(str, sorted(discovered_pids))) + r")\b", re.I) if discovered_pids else None
    rows = []
    for seq, line in enumerate(lines, 1):
        if explicit.search(line):
            reason = "bundle_id"
        else:
            header = header_pid.search(line)
            if (header and int(header.group(1)) in discovered_pids) or (pid_reference and pid_reference.search(line)):
                reason = "process_id"
            elif executables and executables.search(line):
                # Avoid logs from a same-named executable with a different PID.
                if discovered_pids and header and executables.search(line[:header.start()]):
                    continue
                reason = "app_name_or_executable"
            else:
                continue
        rows.append({"seq": seq, "text": line, "match": reason, "issue": bool(ISSUE_PATTERN.search(line))})
    return rows, sorted(discovered_pids)


def save_capture(meta, rows):
    CAPTURE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=CAPTURE_DIR, delete=False) as file:
            temp_path = Path(file.name)
            file.write(json.dumps(meta, ensure_ascii=False) + "\n")
            for row in rows:
                file.write(json.dumps(row, ensure_ascii=False) + "\n")
        os.replace(temp_path, CAPTURE_DIR / f"{meta['capture_id']}.jsonl")
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()


def capture_path(capture_id):
    if not isinstance(capture_id, str) or not re.fullmatch(r"[0-9a-f]{32}", capture_id):
        raise ValueError("Use a capture ID returned by start or list.")
    return CAPTURE_DIR / f"{capture_id}.jsonl"


class Capture:
    def __init__(self, bundle, device, duration):
        self.id = uuid.uuid4().hex
        self.bundle = bundle
        self.device = device
        self.duration = duration
        self.lock = threading.Lock()
        self.ready = threading.Event()
        self.stop = threading.Event()
        self.done = threading.Event()
        self.lines = []
        self.names = set()
        self.process_names = set()
        self.process_name = None
        self.executable_hint = None
        self.pids = set()
        self.app_name = None
        self.app_detected = False
        self.metadata_warning = None
        self.status = "starting"
        self.started_at = now()
        self.finished_at = None
        self.end_reason = None
        self.storage_warning = None
        self.final_rows = None
        self.final_pids = None

    def lookup_app(self):
        while not self.stop.is_set():
            try:
                app = application_info(self.device["id"], self.bundle)
                with self.lock:
                    if app:
                        self.app_detected = True
                        self.app_name = app.get("name") or self.app_name
                        self.metadata_warning = None
                        self.process_name = app.get("processName") or self.process_name
                        self.executable_hint = app.get("executableHint") or self.executable_hint
                        for name in (app.get("name"), app.get("processName"), app.get("executableHint")):
                            if name:
                                self.names.add(name)
                        for name in (app.get("processName"), app.get("executableHint")):
                            if name:
                                self.process_names.add(name)
                        if app.get("pid"):
                            self.pids.add(app["pid"])
                    elif not self.app_detected:
                        self.metadata_warning = "Bundle ID was not found in the installed app list. Waiting for matching system logs."
            except (RuntimeError, OSError) as exc:
                with self.lock:
                    self.metadata_warning = str(exc)
            self.stop.wait(0.7)

    def snapshot(self):
        with self.lock:
            raw_count = len(self.lines)
            meta = {"capture_id": self.id, "bundle_id": self.bundle, "device": self.device,
                    "duration_seconds": self.duration, "status": self.status, "started_at": self.started_at,
                    "finished_at": self.finished_at, "end_reason": self.end_reason,
                    "application_name": self.app_name, "app_metadata_resolved": self.app_detected,
                    "process_names": sorted(self.process_names), "process_name": self.process_name,
                    "executable_hint": self.executable_hint, "metadata_warning": self.metadata_warning,
                    "storage_warning": self.storage_warning}
            names = sorted(self.names)
            pids = set(self.pids)
            lines = list(self.lines)
            final_rows = self.final_rows
            final_pids = self.final_pids
        if final_rows is None:
            rows, pids = matching_rows(lines, self.bundle, names, pids)
        else:
            rows, pids = final_rows, final_pids
            raw_count = self.raw_count
        meta.update(captured_device_lines=raw_count, matched_lines=len(rows),
                    issue_count=sum(row["issue"] for row in rows), process_ids=sorted(pids),
                    app_process_observed=bool(pids))
        return meta, rows

    def run(self):
        lookup = threading.Thread(target=self.lookup_app, daemon=True)
        lookup.start()
        partial = ""
        size = 0
        status = "completed"
        reason = "Capture duration elapsed."
        try:
            with syslog_events(self.device["id"]) as events:
                deadline = time.monotonic() + self.duration
                for kind, text in events:
                    if kind == "started":
                        with self.lock:
                            self.status = "capturing"
                        self.ready.set()
                    elif kind == "log":
                        size += len(text.encode("utf-8"))
                        if size > MAX_CAPTURE_BYTES:
                            status, reason = "limit_reached", "Capture reached its 24 MiB safety limit; all collected matching logs are retained."
                            break
                        pieces = (partial + text).split("\n")
                        partial = pieces.pop()
                        with self.lock:
                            self.lines.extend(line.rstrip("\r") for line in pieces)
                    elif kind == "ended":
                        status, reason = "disconnected", text
                        break
                    if self.stop.is_set():
                        status, reason = "stopped", "Capture stopped on request."
                        break
                    if time.monotonic() >= deadline:
                        break
        except (RuntimeError, OSError, ValueError) as exc:
            status, reason = "failed", str(exc)
        except Exception as exc:
            status, reason = "failed", f"USB log capture failed: {exc}"
        finally:
            self.stop.set()
            lookup.join(timeout=4)
            with self.lock:
                if partial:
                    self.lines.append(partial.rstrip("\r"))
                self.status = status
                self.finished_at = now()
                self.end_reason = reason
            self.ready.set()
            meta, rows = self.snapshot()
            with self.lock:
                self.raw_count = meta["captured_device_lines"]
                self.final_rows = rows
                self.final_pids = meta["process_ids"]
                self.lines.clear()
            try:
                save_capture(meta, rows)
            except OSError as exc:
                with self.lock:
                    self.storage_warning = f"Could not save capture locally: {exc}. It remains available while the host bridge is running."
            else:
                with ACTIVE_LOCK:
                    ACTIVE.pop(self.id, None)
            finally:
                self.done.set()


def start_capture(body):
    bundle = bundle_id(body.get("bundle_id"))
    duration = max(5, min(180, int(body.get("duration_seconds", 60))))
    available = devices()
    if not available:
        raise ValueError("No USB iPhone found. Connect and trust your iPhone first.")
    if body.get("device_id"):
        udid = validate_device(body)
        device = next((item for item in available if item["id"] == udid), None)
        if not device:
            raise ValueError("Selected USB device is not connected.")
    elif len(available) == 1:
        device = available[0]
    else:
        return {"error": "Multiple USB iPhones are connected. Select device_id and try again.", "devices": available}
    with ACTIVE_LOCK:
        existing = next((capture for capture in ACTIVE.values() if capture.device["id"] == device["id"] and not capture.done.is_set()), None)
        if existing:
            return {"error": "A capture is already running on this iPhone. Stop it or read its logs first.", "capture_id": existing.id, "bundle_id": existing.bundle}
        capture = Capture(bundle, device, duration)
        ACTIVE[capture.id] = capture
    threading.Thread(target=capture.run, daemon=True).start()
    capture.ready.wait(timeout=5)
    meta, _ = capture.snapshot()
    if meta["status"] == "capturing":
        meta["next_step"] = "Capture is active. Ask the user to open the app now, then read the capture after waiting for reproduction."
    return meta


def get_capture(capture_id, wait_seconds=0, stop=False):
    path = capture_path(capture_id)
    with ACTIVE_LOCK:
        capture = ACTIVE.get(capture_id)
    if capture:
        if stop:
            capture.stop.set()
        capture.done.wait(timeout=max(0, min(25, wait_seconds)))
        return capture.snapshot()
    if not path.is_file():
        raise ValueError("Capture not found. List captures to get an available capture ID.")
    with path.open(encoding="utf-8") as file:
        meta = json.loads(file.readline())
        rows = [json.loads(line) for line in file]
    return meta, rows


def list_captures(body):
    bundle = bundle_id(body["bundle_id"]) if body.get("bundle_id") else None
    with ACTIVE_LOCK:
        active = list(ACTIVE.values())
    results = {capture.id: capture.snapshot()[0] for capture in active if not bundle or capture.bundle == bundle}
    for path in CAPTURE_DIR.glob("*.jsonl"):
        if path.stem in results:
            continue
        try:
            with path.open(encoding="utf-8") as file:
                meta = json.loads(file.readline())
        except (OSError, ValueError):
            continue
        if not bundle or meta["bundle_id"] == bundle:
            results[meta["capture_id"]] = meta
    sorted_results = sorted(results.values(), key=lambda item: item["started_at"], reverse=True)
    limit = max(1, min(100, int(body.get("limit", 20))))
    return {"total": len(sorted_results), "captures": sorted_results[:limit]}


def search_capture(body):
    meta, rows = get_capture(body.get("capture_id"), int(body.get("wait_seconds", 0)))
    query = str(body.get("query") or "").casefold()
    after_seq = max(0, int(body.get("after_seq", 0)))
    limit = max(1, min(250, int(body.get("limit", 80))))
    matching = [row for row in rows if row["seq"] > after_seq and (not query or query in row["text"].casefold()) and (not body.get("errors_only") or row["issue"])]
    page = []
    remaining = MAX_RESPONSE_CHARS
    tail = body.get("tail") is True
    selected = matching[-limit:] if tail else matching[:limit]
    for row in selected:
        if remaining <= 0:
            break
        text = row["text"]
        width = min(5000, remaining)
        start = max(0, text.casefold().find(query) - width // 3) if query and len(text) > width else 0
        snippet = text[start:start + width]
        page.append({**row, "text": snippet, "text_offset": start, "truncated": len(snippet) < len(text)})
        remaining -= len(snippet)
    return {**meta, "search_matches": len(matching), "returned": len(page),
            "next_after_seq": page[-1]["seq"] if page and page[-1]["seq"] < matching[-1]["seq"] else None,
            "earlier_matches_omitted": max(0, len(matching) - len(selected)) if tail else 0,
            "logs": page,
            "note": "Log severity and app-name context matches are heuristics. Use actual messages, exact bundle/PID matches, and surrounding sequence numbers as evidence; a lack of matching logs does not prove the app is healthy."}


def _crash_directory(capture_id):
    return capture_path(capture_id).with_suffix(".crashes")


def capture_crash_list(body):
    capture_id = body.get("capture_id")
    meta, _ = get_capture(capture_id)
    return list_reports(_crash_directory(capture_id), meta, refresh=body.get("refresh", True))


def capture_crash_read(body):
    capture_id = body.get("capture_id")
    meta, _ = get_capture(capture_id)
    return read_report(_crash_directory(capture_id), body.get("report_id"), meta["bundle_id"])


def captured_crash_reports(body):
    result = capture_crash_list(body)
    limit = max(1, min(5, int(body.get("limit", 3))))
    reports = []
    for item in result["reports"][:limit]:
        report = read_report(_crash_directory(result["capture_id"]), item["report_id"], result["bundle_id"])
        text = report["text"]
        reports.append({**report, "text": text[:15000], "truncated": report["truncated"] or len(text) > 15000})
    return {**result, "reports": reports,
            "note": "Reports are copied without deletion. Full verified reports are saved with the capture; use triage_ios_crash for symbolication. Compare report timestamps with the capture."}


def handle(action, body):
    if not isinstance(body, dict):
        raise ValueError("Expected a JSON object.")
    if action == "start":
        return start_capture(body)
    if action == "list":
        return list_captures(body)
    if action == "read":
        return search_capture(body)
    if action == "stop":
        return get_capture(body.get("capture_id"), wait_seconds=5, stop=True)[0]
    if action == "crashes":
        return captured_crash_reports(body)
    if action == "crash-list":
        return capture_crash_list(body)
    if action == "crash-report":
        return capture_crash_read(body)
    raise ValueError("Unknown log capture operation.")
