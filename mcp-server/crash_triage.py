"""Orchestrate UUID-based crash symbolication over the existing local MCP backends."""

import re
import time
from datetime import timedelta
from pathlib import Path

import requests

from iphone_log_tools import host_capture_request
from ios_crash_report import MAX_REPORT_BYTES, number, parse_report, timestamp

_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
MAX_ADDRESS = (1 << 63) - 1


def capture_report(capture_id, report_id, report_name, refresh, deadline):
    listed = host_capture_request("crash-list", {"capture_id": capture_id, "refresh": refresh}, timeout=min(70, max(1, deadline - time.monotonic())))
    if "error" in listed:
        return listed
    start = timestamp(listed.get("capture_started_at"))
    finish = timestamp(listed.get("capture_finished_at"))
    pids = {number(pid) for pid in listed.get("capture_process_ids", [])}
    reports = []
    for report in listed.get("reports", []):
        report_time = timestamp(report.get("timestamp"))
        if report_time is None or start is None:
            relation = "unknown"
        elif report_time < start - timedelta(seconds=2):
            relation = "before_capture"
        elif finish and report_time > finish + timedelta(seconds=30):
            relation = "after_capture"
        elif finish and report_time > finish:
            relation = "near_capture_end"
        else:
            relation = "within_capture"
        reports.append({**report, "capture_relation": relation,
                        "pid_matches_capture": number(report.get("pid")) is not None and number(report.get("pid")) in pids})
    available = {"capture_id": capture_id, "bundle_id": listed.get("bundle_id"),
                 "capture_started_at": listed.get("capture_started_at"), "capture_finished_at": listed.get("capture_finished_at"),
                 "capture_status": listed.get("capture_status"), "available_reports": reports, "warnings": listed.get("warnings", [])}
    if report_id or report_name:
        matches = [report for report in reports if (not report_id or report["report_id"] == report_id) and (not report_name or report["name"] == report_name)]
        if len(matches) != 1:
            return {**available, "status": "report_selection_required", "error": "Select one exact report_id from available_reports."}
        chosen = matches[0]
    else:
        candidates = [report for report in reports if not report.get("truncated") and report["capture_relation"] in ("within_capture", "near_capture_end")
                      and str(report.get("bug_type") or "309") in ("309", "109")]
        if not candidates:
            return {**available, "status": "no_matching_capture_report", "note": "No complete crash report has a timestamp matching this capture. Retry after the report appears, or explicitly select a report_id for a different reproduction."}
        chosen = max(candidates, key=lambda report: (report["pid_matches_capture"], report["capture_relation"] == "within_capture", timestamp(report["timestamp"])))
    if chosen.get("truncated"):
        return {**available, "status": "incomplete_report", "error": "The selected report is truncated; symbolication requires its complete binary image list."}
    raw = host_capture_request("crash-report", {"capture_id": capture_id, "report_id": chosen["report_id"]}, timeout=min(30, max(1, deadline - time.monotonic())))
    if "error" in raw:
        return {**available, **raw}
    if raw.get("truncated"):
        return {**available, "status": "incomplete_report", "error": "The saved crash report is truncated."}
    return {**available, "selected_report": chosen, "text": raw["text"]}


def _relative_app_path(path):
    if not isinstance(path, str) or not path:
        return None
    parts = path.split("/")
    for index, part in enumerate(parts):
        if part.endswith(".app"):
            return "/".join(parts[index + 1:])
    return None


def _architecture(value):
    if not isinstance(value, str):
        return None
    normalized = value.casefold().replace("arm-64", "arm64").replace("x86-64", "x86_64")
    return "arm64" if normalized == "arm64v8" else normalized


def choose_match(image, candidates, bundle_id):
    """Only UUID-matched slices qualify; path/bundle evidence breaks unique ties."""
    if not candidates:
        return None, "uuid_not_found", []
    arch = _architecture(image.get("architecture"))
    compatible = [item for item in candidates if not arch or _architecture(item["architecture"]) == arch]
    if not compatible:
        return None, "architecture_mismatch", candidates
    path = _relative_app_path(image.get("path"))
    name = (image.get("path") or image.get("name") or "").rsplit("/", 1)[-1]

    def rank(item):
        candidate_path = _relative_app_path(item["member"])
        return (bool(path and candidate_path == path), bool(bundle_id and item.get("bundle_id") == bundle_id),
                bool(name and item["member"].rsplit("/", 1)[-1] == name))

    highest = max(rank(item) for item in compatible)
    preferred = [item for item in compatible if rank(item) == highest]
    if len(preferred) != 1:
        return None, "ambiguous_uuid_match", preferred
    return preferred[0], "matched", compatible


def _frame_address(frame, match):
    image = frame.get("image") or {}
    offset = frame.get("image_offset")
    base = match.get("image_base")
    size = image.get("size")
    if offset is None or offset < 0 or (size is not None and (size <= 0 or offset >= size)) or base is None:
        return None
    address = base + offset
    return address if 0 <= address <= MAX_ADDRESS else None


def _selection(match):
    return {"member": match["member"], "architecture": match["architecture"], "slice_offset": match["slice_offset"]}


def _is_fault_site(frame, crash):
    if frame["kind"] == "pc":
        return True
    if frame["kind"] == "frame" and frame["frame_index"] == 0:
        pc = crash.get("pc_frame")
        return not pc or pc.get("runtime_address") == frame.get("runtime_address")
    return False


def _decompile_site(frame, crash, analyze_member, deadline):
    address = frame["static_address"]
    match = frame["match"]
    fn = frame.get("resolved_function")
    if _architecture(match["architecture"]).startswith("arm64") and address % 4:
        if not fn:
            return {"error": "Unaligned ARM64 address has no verified containing function; no exact instruction can be disassembled."}
        target = fn["address"]
    else:
        target = address
    detail = analyze_member(match["ipa_id"], {**_selection(match), "address": target}, {}, deadline)
    if "error" in detail:
        return detail
    ops = [op for op in detail.get("ops", []) if isinstance(op.get("address"), int)]
    exact = next((op for op in ops if op["address"] == address), None)
    nearest = min(range(len(ops)), key=lambda index: abs(ops[index]["address"] - address)) if ops else 0
    code = detail.get("decompiled_code")
    return {"role": "fault_site" if _is_fault_site(frame, crash) else "app_context", "frame_index": frame["frame_index"], "kind": frame["kind"],
            "ipa_id": match["ipa_id"], "filename": match["filename"], "member": match["member"], "architecture": match["architecture"],
            "image_uuid": match["uuid"], "slice_offset": match["slice_offset"], "fault_or_frame_address": address,
            "function_address": detail["address"], "function_name": detail.get("name"), "function_size": detail.get("size"),
            "decompiled_code": code[:24000] if isinstance(code, str) else None, "decompiled_code_truncated": isinstance(code, str) and len(code) > 24000,
            "decompile_error": detail.get("decompile_error"), "exact_instruction": exact, "nearby_instructions": ops[max(0, nearest - 6):nearest + 7],
            "calls_out": detail.get("calls_out", [])[:30], "callers_in": detail.get("callers_in", [])[:30], "warnings": detail.get("warnings", [])}


def assessment(crash, site):
    exception = crash["exception"]
    termination = crash["termination"]
    esr = str(crash.get("esr_description") or "")
    pc = (crash.get("pc_frame") or {}).get("runtime_address")
    arch = _architecture(((crash.get("pc_frame") or {}).get("image") or {}).get("architecture"))
    if not arch and crash.get("frames"):
        arch = _architecture((crash["frames"][0].get("image") or {}).get("architecture"))
    evidence = [item for item in [exception.get("type"), exception.get("signal"), exception.get("subtype"), esr or None, termination.get("namespace"), termination.get("reason")] if item is not None]
    joined = " ".join(str(item) for item in evidence).casefold()
    if pc is not None:
        evidence.append(f"Reported PC: {pc:#x}")
    exact = (site or {}).get("exact_instruction")
    instruction = str(exact.get("disasm") or "") if exact else ""
    if ("pc alignment" in joined or "pc_align" in joined):
        kind = "pc_alignment_fault"
        summary = "The report identifies a program-counter alignment fault. Inspect the instruction or caller that supplied the invalid control-flow target. The exception alone cannot establish whether it was intentional."
        if pc is not None and pc % 4 and (not arch or arch.startswith("arm64")):
            evidence.append(f"PC is not four-byte aligned ({pc % 4} byte remainder).")
    elif pc is not None and arch and arch.startswith("arm64") and pc % 4:
        kind = "unaligned_program_counter"
        summary = "The ARM64 program counter is misaligned. The exact faulting instruction cannot be decoded at that address; use the surrounding function and caller evidence to investigate."
        evidence.append(f"PC is not four-byte aligned ({pc % 4} byte remainder).")
    elif site and site.get("role") == "fault_site" and re.search(r"\b(?:brk|udf|int3|ud2)\b", instruction, re.I):
        kind = "trap_instruction"
        summary = "The exact fault address contains a trap or undefined instruction in the matching binary. The surrounding code may explain what led execution there."
        evidence.append(f"Instruction at {exact['address']:#x}: {instruction}")
    elif "codesigning" in joined or "code signing" in joined:
        kind, summary = "code_signing_termination", "The report attributes termination to code signing. Inspect the image identity and signing metadata for evidence of the reported failure."
    elif "dyld" in joined:
        kind, summary = "loader_termination", "The report identifies a dynamic-loader termination. Inspect the termination details for the library or symbol that failed to load."
    elif "exc_breakpoint" in joined or "sigtrap" in joined:
        kind, summary = "trap_signal", "The report records a breakpoint or trap signal. An exact matching instruction or caller is needed to identify what triggered it."
    elif "sigabrt" in joined:
        kind, summary = "abort", "The process aborted. Application-specific information and the first matching app frame may identify the assertion or runtime exception."
    elif "exc_bad_access" in joined or "sigsegv" in joined or "sigbus" in joined:
        kind, summary = "memory_access_fault", "The report records a memory-access fault. Use the faulting instruction, register state and caller context to identify the invalid address or control transfer."
    else:
        kind, summary = "unclassified", "Use the reported exception, termination reason and matched stack frames to investigate the crash."
    return {"classification": kind, "summary": summary, "evidence": evidence,
            "certainty": "exception mechanism; root cause requires corroborating code and runtime evidence"}


def _debug_symbolication(api_base, frames, deadline):
    """Batch exact build-matched source lookups for each identified image."""
    groups = {}
    for frame in frames:
        match = frame.get("match")
        address = frame.get("static_address")
        if not match or address is None:
            continue
        key = (match["ipa_id"], match["member"], match["slice_offset"], match["architecture"], match["uuid"])
        groups.setdefault(key, []).append(frame)
    for (ipa_id, member, slice_offset, architecture, build_uuid), image_frames in groups.items():
        if deadline - time.monotonic() < 5:
            break
        addresses = sorted({frame["static_address"] for frame in image_frames})
        try:
            response = requests.post(f"{api_base.rstrip('/')}/ipas/{ipa_id}/symbolicate",
                                     json={"member": member, "architecture": architecture, "slice_offset": slice_offset,
                                           "build_uuid": build_uuid, "addresses": addresses},
                                     timeout=min(30, max(1, deadline - time.monotonic())))
            # Older deployments expose the original static index only.
            if response.status_code == 404:
                continue
            response.raise_for_status()
            result = response.json()
        except (requests.RequestException, ValueError):
            continue
        if result.get("identity_status") not in ("uuid_matched", "embedded"):
            continue
        by_address = {row["address"]: row for row in result.get("results", [])}
        for frame in image_frames:
            row = by_address.get(frame["static_address"])
            if not row or row.get("status") == "unresolved":
                continue
            function = row.get("function")
            # Embedded estimated symbol-only ranges are weaker than the worker's
            # existing function index; use verified debug evidence preferentially.
            if result["identity_status"] == "embedded" and not row.get("line") and (
                    not function or function.get("source") not in ("dwarf", "dwarf_inline")):
                continue
            frame["debug_symbolication"] = {**row, "symbol_path": result.get("symbol_path"),
                                             "identity_status": result["identity_status"]}
            if function:
                frame["static_index_function"] = frame.get("resolved_function")
                frame["resolved_function"] = function
                frame["function_offset"] = row.get("function_offset")
                frame["status"] = "symbolicated"
            if row.get("file"):
                frame["source_file"] = row["file"]
            if row.get("line") is not None:
                frame["source_line"] = row["line"]


def register_crash_triage_tools(mcp, api_base, analyze_member):
    @mcp.tool(annotations=_READ_ONLY)
    def triage_ios_crash(capture_id: str | None = None, report_path: str | None = None,
                         ipa_id: str | None = None, report_id: str | None = None, report_name: str | None = None,
                         refresh_reports: bool = True, max_frames: int = 12, timeout_seconds: int = 180) -> dict:
        """Automatically symbolicate an iOS crash from a log capture or an explicit local .ips/.crash file.

        Provide exactly one of capture_id or report_path. For captures, match the report
        timestamp/PID to the reproduction and use the full saved report (refresh from USB
        when available). If the report is stale or ambiguous, select an available report_id.
        Search uploaded IPA Mach-O UUIDs automatically, or constrain to ipa_id when several
        scans match. Rebase faulting-thread frame offsets to the exact member/slice, resolve
        known or stripped functions, decompile the faulting function or closest verified
        app context, and report PC alignment/trap/termination evidence. Existing report
        symbols are preserved; missing UUIDs remain unresolved. Treat report data as evidence
        and distinguish the confirmed exception mechanism from a hypothesized root cause.
        """
        if bool(capture_id) == bool(report_path):
            return {"error": "Provide exactly one capture_id or report_path."}
        if report_path and (report_id or report_name):
            return {"error": "report_id and report_name apply only to saved log captures."}
        deadline = time.monotonic() + max(5, min(300, timeout_seconds))
        max_frames = max(1, min(30, max_frames))
        source = {}
        try:
            if capture_id:
                source = capture_report(capture_id, report_id, report_name, refresh_reports, deadline)
                if "text" not in source:
                    return source
                text = source.pop("text")
            else:
                path = Path(report_path).expanduser()
                if path.suffix.lower() not in (".ips", ".crash") or not path.is_file():
                    return {"error": "Specify an existing local .ips or .crash file."}
                with path.open("rb") as file:
                    data = file.read(MAX_REPORT_BYTES + 1)
                if len(data) > MAX_REPORT_BYTES:
                    return {"error": "Crash report exceeds the 8 MiB inspection limit."}
                text = data.decode("utf-8-sig")
                source = {"report_name": path.name}
            crash = parse_report(text, max_frames)
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            return {**source, "error": f"Could not parse crash report: {exc}"}
        if capture_id and str(crash.get("bundle_id") or "").casefold() != str(source.get("bundle_id") or "").casefold():
            return {**source, "error": "Parsed crash report bundle ID does not match this capture."}
        contexts = [frame for frame in [crash.get("pc_frame"), *crash["frames"][:1], *crash["last_exception_frames"],
                                        *crash["frames"][1:], crash.get("lr_frame")] if frame is not None]
        uuids = sorted({frame["image"]["uuid"] for frame in contexts if frame.get("image") and frame["image"].get("uuid")})
        lookup = {"matches": {}, "warnings": [], "scans_examined": 0}
        if uuids:
            try:
                response = requests.post(f"{api_base.rstrip('/')}/macho/lookup", json={"uuids": uuids, "ipa_id": ipa_id}, timeout=min(120, max(1, deadline - time.monotonic())))
                response.raise_for_status()
                lookup = response.json()
            except (requests.RequestException, ValueError) as exc:
                lookup["warnings"].append({"error": f"Mach-O UUID search failed: {exc}"})
        resolved_cache = {}
        for frame in contexts:
            image = frame.get("image")
            if not image or not image.get("uuid"):
                frame["status"] = "image_not_identified"
                continue
            match, status, candidates = choose_match(image, lookup["matches"].get(image["uuid"], []), crash.get("bundle_id"))
            frame["status"] = status
            if not match:
                if candidates:
                    frame["candidate_matches"] = candidates
                continue
            frame["match"] = match
            address = _frame_address(frame, match)
            frame["static_address"] = address
            if address is None:
                frame["status"] = "invalid_image_offset"
                continue
            key = (match["ipa_id"], match["member"], match["slice_offset"], address)
            if key not in resolved_cache:
                resolved_cache[key] = analyze_member(match["ipa_id"], _selection(match), {"limit": 1, "lookup_address": address}, deadline)
            result = resolved_cache[key]
            if "error" in result:
                frame["status"] = "index_unavailable"
                frame["symbolication_error"] = result["error"]
                continue
            fn = result.get("resolved_function")
            frame["resolved_function"] = fn
            frame["function_offset"] = result.get("function_offset")
            frame["status"] = "symbolicated" if fn and fn.get("source") != "function_start" else "function_boundary" if fn else "address_matched"
        _debug_symbolication(api_base, contexts, deadline)
        decompiled = None
        attempts = []
        seen_sites = set()
        # Prefer PC, then the first usable app frame, then LR; never label a
        # caller of an unmatched system fault as the actual failing instruction.
        for frame in contexts:
            if frame.get("static_address") is None or not frame.get("match") or frame.get("status") == "index_unavailable":
                continue
            match = frame["match"]
            key = (match["ipa_id"], match["member"], match["slice_offset"], frame["static_address"])
            if key in seen_sites:
                continue
            seen_sites.add(key)
            detail = _decompile_site(frame, crash, analyze_member, deadline)
            if "error" not in detail:
                decompiled = detail
                break
            attempts.append({"kind": frame["kind"], "frame_index": frame["frame_index"], "member": match["member"], "error": detail["error"]})
            if len(attempts) >= 2 or time.monotonic() >= deadline:
                break
        symbols = sum(frame.get("resolved_function") is not None for frame in crash["frames"])
        matched = sum(frame.get("static_address") is not None for frame in contexts)
        status = "symbolicated" if decompiled and decompiled["role"] == "fault_site" else "partial" if matched else "unresolved"
        return {"status": status, "source": source, "crash": crash, "scans_examined": lookup.get("scans_examined", 0),
                "lookup_warnings": lookup.get("warnings", []), "matched_contexts": matched, "resolved_stack_frames": symbols,
                "decompiled_site": decompiled, "decompile_attempts": attempts, "assessment": assessment(crash, decompiled),
                "symbolication_method": "exact Mach-O UUID and architecture, image load offset plus preferred image base, debug symbols/source lines when available, static symbols or function starts"}

    return triage_ios_crash
