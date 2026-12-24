"""Unified Flutter AOT workflows over the existing analysis endpoints."""

import time
from bisect import bisect_right
from typing import Literal
from urllib.parse import quote

import requests

from artifact_tools import api_error

Platform = Literal["ios", "android"]
_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}


def register_flutter_tools(mcp, api_base, member_analysis, android_result):
    def endpoint(scan_id, platform):
        collection = "ipas" if platform == "ios" else "apks"
        return f"{api_base.rstrip('/')}/{collection}/{quote(scan_id, safe='')}"

    def metadata(scan_id, platform, member, architecture, slice_offset):
        try:
            response = requests.get(endpoint(scan_id, platform) + "/flutter-info",
                                    params={"member": member, "architecture": architecture, "slice_offset": slice_offset},
                                    timeout=60)
            response.raise_for_status()
            info = response.json()
            return info
        except (requests.RequestException, ValueError) as exc:
            return api_error(exc)

    def selection(info):
        return {"member": info["member"], "architecture": info["architecture"], "slice_offset": info["slice_offset"]}

    def matches(entry, query):
        return (query in entry["name"].casefold() or query in hex(entry["address"])
                or any(query in alias.casefold() for alias in entry.get("aliases", [])))

    def android_index(scan_id, info, timeout_seconds=120):
        try:
            return android_result(scan_id, info["member"], timeout_seconds=timeout_seconds)
        except (requests.RequestException, ValueError, TimeoutError) as exc:
            return api_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    def get_flutter_info(scan_id: str, platform: Platform, member: str | None = None,
                         architecture: str | None = None, slice_offset: int | None = None) -> dict:
        """Discover Flutter AOT libraries in an IPA/APK/AAB, and inspect one member.
        Returns snapshot variant, symbols, hash, features, architecture, engine
        Dart version, Flutter release when identifiable, and debug/protection hints.
        Omit member to select the preferred app library (arm64 on Android)."""
        return metadata(scan_id, platform, member, architecture, slice_offset)

    @mcp.tool(annotations=_READ_ONLY)
    def list_flutter_functions(scan_id: str, platform: Platform, member: str | None = None,
                               architecture: str | None = None, slice_offset: int | None = None,
                               query: str = "", offset: int = 0, limit: int = 50,
                               timeout_seconds: int = 120) -> dict:
        """List Dart AOT functions from either ELF libapp.so or Mach-O App.framework/App.
        Names are recovered from the snapshot where possible; unnamed entries retain
        verified instruction-table boundaries. Search names/aliases or hex addresses.
        Follow next_offset, and reuse member, architecture and slice_offset."""
        info = metadata(scan_id, platform, member, architecture, slice_offset)
        if "error" in info:
            return info
        if info["snapshot_variant"] == "unknown" and platform == "android":
            return {"error": "No supported Dart AOT snapshot symbols", "code": "NO_AOT_SYMBOLS",
                    "expected_symbol_sets": info["expected_symbol_sets"],
                    "detected_symbols": [symbol["name"] for symbol in info["snapshot_symbols"]]}
        offset, limit = max(0, offset), max(1, min(300, limit))
        meta = selection(info)
        if platform == "ios":
            return member_analysis(scan_id, {**meta, "retry": True},
                                   {"query": query, "offset": offset, "limit": limit},
                                   time.monotonic() + max(1, timeout_seconds))
        entries = android_index(scan_id, info, timeout_seconds)
        if isinstance(entries, dict):
            return entries
        filtered = [entry for entry in entries if not query or matches(entry, query.casefold())]
        page = filtered[offset:offset + limit]
        end = offset + len(page)
        return {**meta, "snapshot_variant": info["snapshot_variant"], "total_matches": len(filtered),
                "results": page, "offset": offset, "returned_count": len(page),
                "indexed_function_count": len(entries),
                "recovered_name_count": sum(fn.get("name_source") == "dart_snapshot" for fn in entries),
                "next_offset": end if end < len(filtered) else None, "truncated": end < len(filtered)}

    @mcp.tool(annotations=_READ_ONLY)
    def get_flutter_function(scan_id: str, platform: Platform, member: str | None = None,
                             architecture: str | None = None, slice_offset: int | None = None,
                             address: int | str | None = None, name: str | None = None,
                             include_assembly: bool = False, timeout_seconds: int = 120) -> dict:
        """Resolve a Dart function by exact VM address, interior address or name/alias.
        Returns the resolved function, native decompilation and Dart pseudocode when
        supported. Ambiguous names return candidates for selection."""
        if (address is None) == (name is None):
            return {"error": "Provide exactly one address or function name."}
        try:
            address = int(address, 0) if isinstance(address, str) else address
        except ValueError:
            return {"error": "Address must be an integer or hexadecimal string."}
        if address is not None and address < 0:
            return {"error": "Address must be non-negative."}
        info = metadata(scan_id, platform, member, architecture, slice_offset)
        if "error" in info:
            return info
        meta = selection(info)
        deadline = time.monotonic() + max(1, timeout_seconds)
        if platform == "ios":
            params = {"query": name or "", "limit": 300 if name else 1}
            if address is not None:
                params["lookup_address"] = address
            index = member_analysis(scan_id, {**meta, "retry": True}, params, deadline)
            if "error" in index:
                return index
            entries = index.get("results", [])
            resolved = index.get("resolved_function") if address is not None else None
        else:
            entries = android_index(scan_id, info, max(1, int(deadline - time.monotonic())))
            if isinstance(entries, dict):
                return entries
            resolved = None
            if address is not None:
                position = bisect_right(entries, address, key=lambda fn: fn["address"]) - 1
                if position >= 0:
                    candidate = entries[position]
                    if candidate["address"] <= address < candidate["address"] + candidate["size"]:
                        resolved = candidate
            else:
                entries = [fn for fn in entries if matches(fn, name.casefold())]
        if name is not None:
            exact = [fn for fn in entries if name.casefold() == fn["name"].casefold()
                     or any(name.casefold() == alias.casefold() for alias in fn.get("aliases", []))]
            choices = exact or entries
            if len(choices) != 1:
                return {"error": "Function name is ambiguous" if choices else "Function name not found",
                        "candidates": choices[:25], **meta}
            resolved = choices[0]
        if not resolved:
            return {"error": "Address does not resolve to an indexed Dart AOT function", **meta}
        if platform == "ios":
            detail = member_analysis(scan_id, {**meta, "address": resolved["address"], "retry": True},
                                     {}, deadline)
        else:
            try:
                detail = android_result(scan_id, info["member"], resolved["address"],
                                        timeout_seconds=max(1, int(deadline - time.monotonic())))
            except (requests.RequestException, ValueError, TimeoutError) as exc:
                return api_error(exc)
        if "error" in detail:
            return {**detail, "resolved_function": resolved, **meta}
        if not include_assembly:
            detail.pop("ops", None)
        return {**detail, **meta, "resolved_function": resolved, "requested_address": address,
                "function_offset": address - resolved["address"] if address is not None else 0}

    @mcp.tool(annotations=_READ_ONLY)
    def list_flutter_strings(scan_id: str, platform: Platform, member: str | None = None,
                             architecture: str | None = None, slice_offset: int | None = None,
                             query: str = "", offset: int = 0, limit: int = 50,
                             timeout_seconds: int = 120, retry: bool = False) -> dict:
        """Search actual decoded Dart snapshot strings with object references,
        deduplicated matches and server-side masking. Object references identify
        serialized objects; literal_locations reports matching source bytes when found,
        without claiming that a byte match identifies the exact serialized object."""
        info = metadata(scan_id, platform, member, architecture, slice_offset)
        if "error" in info:
            return info
        body = {**selection(info), "query": query, "offset": max(0, offset),
                "limit": max(1, min(300, limit)), "retry": retry}
        deadline = time.monotonic() + max(1, timeout_seconds)
        job_id = None
        while time.monotonic() < deadline:
            try:
                response = requests.post(endpoint(scan_id, platform) + "/flutter-strings", json=body, timeout=30)
                response.raise_for_status()
                result = response.json()
            except (requests.RequestException, ValueError) as exc:
                return api_error(exc)
            if result.get("status") == "done":
                return result
            job_id = result.get("job_id")
            body["retry"] = False
            time.sleep(1)
        return {"error": "Dart string extraction is still running; repeat the request.", "job_id": job_id}
