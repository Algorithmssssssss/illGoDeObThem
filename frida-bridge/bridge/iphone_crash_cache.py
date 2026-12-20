"""Preserve complete, bundle-verified crash reports beside their log capture."""

import hashlib
import json
import os
import re
import tempfile
import subprocess
from pathlib import Path

from .iphone_logs import crash_reports

MAX_REPORT_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024


def report_metadata(text: str) -> dict:
    """Read identity and time from an Apple IPS header/body or translated report."""
    header = {}
    body = {}
    source = text.lstrip("\ufeff \r\n\t")
    if source.startswith("{"):
        decoder = json.JSONDecoder()
        try:
            first, end = decoder.raw_decode(source)
            if isinstance(first, dict):
                if any(key in first for key in ("threads", "usedImages", "bundleInfo", "procName", "exception")):
                    body = first
                else:
                    header = first
                    rest = source[end:].lstrip()
                    if rest:
                        second, _ = decoder.raw_decode(rest)
                        if isinstance(second, dict):
                            body = second
        except (ValueError, RecursionError):
            pass  # a truncated report may still have a valid IPS metadata header
        bundle_info = body.get("bundleInfo")
        body_bundle = bundle_info.get("CFBundleIdentifier") if isinstance(bundle_info, dict) else None
        header_bundle = header.get("bundleID")
        if body_bundle and header_bundle and str(body_bundle).casefold() != str(header_bundle).casefold():
            return {"bundle_id": None}
        return {"bundle_id": body_bundle or header_bundle or body.get("bundleID"),
                "timestamp": body.get("captureTime") or header.get("timestamp"), "incident_id": body.get("incident") or header.get("incident_id"),
                "pid": body.get("pid"), "process": body.get("procName") or header.get("name"), "bug_type": header.get("bug_type")}

    def field(name):
        match = re.search(r"^" + re.escape(name) + r":\s*(.*?)\s*$", text, re.M)
        return match.group(1) if match else None

    process = field("Process") or ""
    pid_match = re.search(r"\[(\d+)\]$", process)
    return {"bundle_id": field("Identifier"), "timestamp": field("Date/Time"), "incident_id": field("Incident Identifier"),
            "pid": int(pid_match.group(1)) if pid_match else None, "process": process.split(" [", 1)[0] or None, "bug_type": None}


def _report_path(directory: Path, report_id: str) -> Path:
    if not isinstance(report_id, str) or not re.fullmatch(r"[0-9a-f]{64}", report_id):
        raise ValueError("Use a report_id returned by the capture crash report list")
    return directory / f"{report_id}.report"


def save_report(directory: Path, report: dict, expected_bundle: str) -> dict | None:
    metadata = report_metadata(report["text"])
    if str(metadata.get("bundle_id") or "").casefold() != expected_bundle.casefold():
        return None
    report_id = hashlib.sha256((report["name"] + "\0" + report["text"]).encode()).hexdigest()
    header = {**metadata, "report_id": report_id, "name": report["name"], "truncated": bool(report["truncated"]),
              "size_bytes": len(report["text"].encode("utf-8"))}
    path = _report_path(directory, report_id)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.exists():
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as file:
                temp_path = Path(file.name)
                file.write(json.dumps(header, ensure_ascii=False) + "\n")
                file.write(report["text"])
            os.replace(temp_path, path)
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
    return header


def read_report(directory: Path, report_id: str, expected_bundle: str) -> dict:
    path = _report_path(directory, report_id)
    if not path.is_file():
        raise ValueError("Crash report not found in this capture")
    with path.open(encoding="utf-8") as file:
        header = json.loads(file.readline())
        if str(header.get("bundle_id") or "").casefold() != expected_bundle.casefold():
            raise ValueError("Crash report does not match the capture's bundle ID")
        text = file.read(MAX_REPORT_BYTES + 1)
    return {**header, "text": text[:MAX_REPORT_BYTES], "truncated": header.get("truncated", False) or len(text) > MAX_REPORT_BYTES}


def list_reports(directory: Path, capture: dict, refresh: bool = True) -> dict:
    warnings = []
    if refresh:
        name = capture.get("process_name") or capture.get("executable_hint") or capture.get("application_name")
        if not name:
            warnings.append("The app executable could not be resolved during capture; only cached reports are available.")
        else:
            try:
                reports = crash_reports(capture["device"]["id"], name, max_report_bytes=MAX_REPORT_BYTES, max_total_bytes=MAX_TOTAL_BYTES)
                for report in reports:
                    save_report(directory, report, capture["bundle_id"])
            except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as exc:
                warnings.append(f"Could not refresh device crash reports: {exc}. Saved reports remain available.")
    reports = []
    for path in directory.glob("*.report"):
        try:
            with path.open(encoding="utf-8") as file:
                metadata = json.loads(file.readline())
            if str(metadata.get("bundle_id") or "").casefold() == capture["bundle_id"].casefold():
                reports.append(metadata)
        except (OSError, ValueError):
            continue
    reports.sort(key=lambda item: (str(item.get("timestamp") or ""), item["name"]), reverse=True)
    return {"capture_id": capture["capture_id"], "bundle_id": capture["bundle_id"],
            "capture_started_at": capture.get("started_at"), "capture_finished_at": capture.get("finished_at"),
            "capture_process_ids": capture.get("process_ids", []), "capture_status": capture.get("status"),
            "reports": reports, "warnings": warnings}
