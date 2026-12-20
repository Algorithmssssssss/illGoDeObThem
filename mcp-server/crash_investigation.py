"""One MCP workflow for reproduction, crash symbolication and signing comparison."""

import time

from iphone_log_tools import host_capture_request

_ACTIVE = {"starting", "capturing"}
_TOOL = {"readOnlyHint": False, "destructiveHint": False, "openWorldHint": False}


def _remaining(deadline):
    return max(1, int(deadline - time.monotonic()))


def _capture_summary(capture):
    keys = ("capture_id", "bundle_id", "device", "status", "started_at", "finished_at", "end_reason",
            "matched_lines", "issue_count", "app_process_observed", "process_ids", "metadata_warning", "storage_warning")
    return {key: capture[key] for key in keys if key in capture}


def _match_for_comparison(triage):
    crash = triage.get("crash") or {}
    site = triage.get("decompiled_site") or {}
    frames = [crash.get("pc_frame"), *crash.get("frames", []), *crash.get("last_exception_frames", []), crash.get("lr_frame")]
    matches = [frame["match"] for frame in frames if frame and frame.get("match") and frame.get("static_address") is not None]
    if site:
        for match in matches:
            if (match["ipa_id"], match["member"], match["slice_offset"]) == (site.get("ipa_id"), site.get("member"), site.get("slice_offset")):
                return match
    return matches[0] if matches else None


def _compact_comparison(result, purpose):
    installed = result.get("installed") or {}
    return {"purpose": purpose, "status": result.get("status", "failed"), "ipa_id": result.get("ipa_id"),
            "uploaded_member": result.get("uploaded_member"), "installed_member": installed.get("member"),
            "installed_access_status": installed.get("access_status"), "installed_bundle_id": installed.get("bundle_id"),
            "error": result.get("error") or installed.get("error") or installed.get("access_error"),
            "comparison": result.get("comparison")}


def _evidence(triage, log_evidence, comparisons):
    findings = []
    assessment = triage.get("assessment")
    site = triage.get("decompiled_site")
    if assessment:
        findings.append({"source": "crash_report", "classification": assessment.get("classification"),
                         "finding": assessment.get("summary"), "evidence": assessment.get("evidence", [])})
    if site:
        findings.append({"source": "matched_macho", "finding": "Faulting function resolved" if site.get("role") == "fault_site" else "App context function resolved",
                         "member": site.get("member"), "image_uuid": site.get("image_uuid"), "function": site.get("function_name"),
                         "function_address": site.get("function_address"), "exact_instruction": site.get("exact_instruction")})
    for entry in comparisons:
        for image in (entry.get("comparison") or {}).get("slices", []):
            changes = image.get("signature_changes") or {}
            if image.get("uuid_equal") is True and image.get("signature_metadata_complete") and (changes or image.get("slot_changes") or image.get("signing_identities_equal") is False):
                findings.append({"source": "installed_vs_uploaded", "finding": "Matching build UUID has different embedded signing metadata; this is consistent with re-signing or a modified signature.",
                                 "purpose": entry["purpose"], "member": entry["uploaded_member"], "architecture": image["architecture"],
                                 "uuid": image.get("installed_uuid"), "changed_fields": sorted(changes),
                                 "identifier": changes.get("identifier"), "team_id": changes.get("team_id"),
                                 "causal_status": "correlation_only"})
            elif image.get("uuid_equal") is False:
                findings.append({"source": "installed_vs_uploaded", "finding": "Installed and uploaded architecture slices have different build UUIDs; the current device binary may differ from the crash build.",
                                 "purpose": entry["purpose"], "installed_uuid": image.get("installed_uuid"), "uploaded_uuid": image.get("uploaded_uuid")})
            elif image.get("uuid_equal") is True and image.get("sha256_equal") is False:
                findings.append({"source": "installed_vs_uploaded", "finding": "Matching build UUID has different binary bytes.", "purpose": entry["purpose"], "architecture": image["architecture"], "uuid": image.get("installed_uuid")})
    if log_evidence.get("issues"):
        findings.append({"source": "capture_logs", "finding": "Captured app-associated issue messages are available for correlation.",
                         "sequences": [row["seq"] for row in log_evidence["issues"]]})
    return findings


def register_crash_investigation_tools(mcp, triage_crash, compare_app):
    @mcp.tool(annotations=_TOOL)
    def investigate_ios_crash(bundle_id: str | None = None, capture_id: str | None = None, report_path: str | None = None,
                              ipa_id: str | None = None, device_id: str | None = None, report_id: str | None = None,
                              duration_seconds: int = 60, wait_seconds: int = 20, stop_capture: bool = False,
                              refresh_reports: bool = True, compare_installed: bool = True, max_frames: int = 12,
                              timeout_seconds: int = 240) -> dict:
        """Full iPhone crash investigation workflow. For a new reproduction pass bundle_id only
        (and optionally device_id/ipa_id); this starts USB capture and immediately returns
        capture_id. Tell the user the capture is active and to open the app, then invoke
        the SAME tool again with capture_id and wait_seconds=20. Repeat while awaiting
        reproduction, or set stop_capture=True after the user reproduced the crash.

        For an existing capture, automatically collect app log evidence, choose the crash
        report from its timestamp/PID, find the exact uploaded Mach-O UUID and architecture,
        symbolicate and decompile the crash site, and compare the installed main executable
        and failing embedded member against the matched upload. A local .ips/.crash file
        can be analyzed with report_path instead. Use ipa_id or report_id when selection is
        ambiguous. If USB/AFC2 is unavailable or the crash is unresolved, return the
        completed evidence and mark the unavailable stage. Findings are evidence for the
        agent's explanation; signing differences are not proof of the crash's root cause.
        Never start a second capture when an investigation already has a capture_id.
        """
        if capture_id and report_path or not (bundle_id or capture_id or report_path):
            return {"error": "Provide bundle_id for a new capture, capture_id for an existing capture, or report_path for a local crash report."}
        deadline = time.monotonic() + max(10, min(600, timeout_seconds))
        if not capture_id and not report_path:
            if report_id or stop_capture:
                return {"error": "report_id and stop_capture require an existing capture_id"}
            capture = host_capture_request("start", {"bundle_id": bundle_id, "device_id": device_id,
                                                      "duration_seconds": max(5, min(180, duration_seconds))}, timeout=min(35, _remaining(deadline)))
            if "error" in capture:
                return {"status": "capture_failed", **capture}
            if capture.get("status") not in _ACTIVE:
                return {"status": "capture_failed", "capture": _capture_summary(capture)}
            starting = capture.get("status") == "starting"
            return {"status": "awaiting_capture_start" if starting else "awaiting_reproduction", "capture_id": capture["capture_id"], "capture": _capture_summary(capture),
                    "next_step": "Wait for the capture to become active by calling this tool again with the capture_id." if starting else "Capture started. Tell the user to open and reproduce the issue on the iPhone now; call investigate_ios_crash again with this capture_id.",
                    "resume_arguments": {"capture_id": capture["capture_id"], "ipa_id": ipa_id, "wait_seconds": wait_seconds,
                                         "compare_installed": compare_installed, "max_frames": max_frames, "timeout_seconds": timeout_seconds}}
        log_evidence = {}
        stages = {}
        capture = None
        if capture_id:
            # Verify the capture identity before stopping it or reading device data.
            capture = host_capture_request("read", {"capture_id": capture_id, "errors_only": True, "wait_seconds": 0, "limit": 20, "tail": True}, timeout=min(30, _remaining(deadline)))
            if "error" in capture:
                return {"status": "capture_unavailable", "capture_id": capture_id, **capture}
            if bundle_id and bundle_id.casefold() != capture.get("bundle_id", "").casefold():
                return {"error": "Requested bundle ID differs from the saved capture"}
            bundle_id = capture.get("bundle_id")
            captured_device = (capture.get("device") or {}).get("id")
            if device_id and captured_device and device_id != captured_device:
                return {"error": "Requested device differs from the saved capture"}
            device_id = captured_device or device_id
            if stop_capture and capture.get("status") in _ACTIVE:
                stopped = host_capture_request("stop", {"capture_id": capture_id}, timeout=min(30, _remaining(deadline)))
                if "error" in stopped:
                    return {"status": "capture_unavailable", "capture_id": capture_id, **stopped}
            if capture.get("status") in _ACTIVE:
                capture = host_capture_request("read", {"capture_id": capture_id, "errors_only": True,
                                                           "wait_seconds": min(25, max(0, wait_seconds), _remaining(deadline)), "limit": 20, "tail": True}, timeout=min(35, _remaining(deadline)))
                if "error" in capture:
                    return {"status": "capture_unavailable", "capture_id": capture_id, **capture}
            log_evidence = {"capture": _capture_summary(capture), "issues": capture.get("logs", []),
                            "next_issue_sequence": capture.get("next_after_seq"), "earlier_issues_omitted": capture.get("earlier_matches_omitted", 0)}
            if capture.get("status") in _ACTIVE and not report_id:
                starting = capture.get("status") == "starting"
                return {"status": "awaiting_capture_start" if starting else "awaiting_reproduction", "capture_id": capture_id, "logs": log_evidence,
                        "next_step": "Capture is still starting. Wait until the capture is active." if starting else "Capture is still running. Wait for the user to reproduce the crash and call this tool again, or set stop_capture=True once reproduction is complete."}
            stages["capture"] = capture.get("status")
            if capture.get("logs") and time.monotonic() < deadline:
                last = capture["logs"][-1]["seq"]
                surrounding = host_capture_request("read", {"capture_id": capture_id, "after_seq": max(0, last - 5), "limit": 12}, timeout=min(20, _remaining(deadline)))
                if "error" not in surrounding:
                    log_evidence["nearby_messages"] = surrounding.get("logs", [])
        else:
            stages["capture"] = "local_report"
        triage = triage_crash(capture_id=capture_id, report_path=report_path, ipa_id=ipa_id, report_id=report_id,
                              refresh_reports=refresh_reports, max_frames=max_frames, timeout_seconds=_remaining(deadline))
        stages["symbolication"] = triage.get("status", "failed" if "error" in triage else "unresolved")
        report_bundle = (triage.get("crash") or {}).get("bundle_id")
        if report_bundle and bundle_id and report_bundle.casefold() != bundle_id.casefold():
            return {"error": "Crash report bundle ID differs from requested bundle ID", "triage": triage}
        bundle_id = bundle_id or report_bundle
        comparisons = []
        match = _match_for_comparison(triage)
        if not compare_installed:
            stages["installed_comparison"] = "skipped_by_request"
        elif not match or not bundle_id:
            stages["installed_comparison"] = "awaiting_exact_macho_match"
        else:
            targets = [("main_executable", None)]
            if not match.get("is_main_binary"):
                targets.append(("fault_or_context_member", match["member"]))
            for purpose, member in targets:
                if comparisons and comparisons[0].get("installed_access_status") == "unavailable":
                    comparisons.append({"purpose": purpose, "status": "partial", "installed_access_status": "unavailable", "error": comparisons[0].get("error")})
                    continue
                if time.monotonic() >= deadline:
                    comparisons.append({"purpose": purpose, "status": "timed_out", "error": "Investigation time budget elapsed"})
                    continue
                comparison = compare_app(bundle_id=bundle_id, ipa_id=match["ipa_id"], device_id=device_id, member=member,
                                         timeout_seconds=_remaining(deadline))
                comparisons.append(_compact_comparison(comparison, purpose))
            stages["installed_comparison"] = "compared" if all(item["status"] == "compared" for item in comparisons) else "partial"
        findings = _evidence(triage, log_evidence, comparisons)
        if stages["symbolication"] in ("no_matching_capture_report", "report_selection_required", "incomplete_report"):
            status = stages["symbolication"]
        elif stages["symbolication"] == "symbolicated" and stages["installed_comparison"] in ("compared", "skipped_by_request"):
            status = "complete"
        else:
            status = "partial"
        return {"status": status, "bundle_id": bundle_id, "capture_id": capture_id, "stages": stages, "logs": log_evidence,
                "matched_scan": {"ipa_id": match["ipa_id"], "filename": match["filename"], "member": match["member"],
                                 "uuid": match["uuid"], "architecture": match["architecture"]} if match else None,
                "triage": triage, "installed_comparisons": comparisons, "findings": findings,
                "root_cause_assessment": {"mechanism": (triage.get("assessment") or {}).get("classification"),
                                          "explanation": (triage.get("assessment") or {}).get("summary"),
                                          "causal_status": "requires corroboration",
                                          "note": "Explain the likely cause using report, instruction, and log evidence. Installed comparison describes the current device; it may differ from the device state at the incident."}}
