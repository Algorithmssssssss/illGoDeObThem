"""MCP server for iOSDeOb / AndroidDeOb — lets an MCP-compatible AI client
(Claude Code, Claude Desktop, etc.) upload an .ipa or .apk to the analysis
stack and query its file tree, classes, functions, manifest, and — most
importantly — decompiled code (Ghidra pseudo-C on iOS, JADX Java + apktool
smali on Android), so the model can reason about what the app actually does. The USB log tools
can also record and search iPhone app logs through the local host bridge.

Runs directly on the host (not inside Docker) over the stdio transport, and
talks to the already-running docker-compose stack's public API port. Start
the stack first (`docker compose up -d` in the project root), then register
this script's interpreter + path with your MCP client (e.g. `claude mcp add`,
or the mcpServers block in claude_desktop_config.json).
"""

import functools
from fnmatch import fnmatchcase
import os
import time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import requests
from mcp.server.mcpserver import MCPServer

from webdeob_tools import register_webdeob_tools
from iphone_log_tools import register_iphone_log_tools
from macho_tools import register_macho_tools
from crash_triage import register_crash_triage_tools
from installed_app_tools import register_installed_app_tools
from crash_investigation import register_crash_investigation_tools
from artifact_tools import register_artifact_tools, api_error
from flutter_tools import register_flutter_tools
from package_security_tools import register_package_security_tools
from debug_symbol_tools import register_debug_symbol_tools
from security_inventory_tools import register_security_inventory_tools
from mobile_workflow_tools import register_mobile_workflow_tools
from elf_tools import register_elf_tools

API_BASE = os.environ.get("IOSDEOB_API_BASE", "http://localhost:8080/api")
DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 300


class NotFoundError(Exception):
    """Raised when the API returns 404 — an unknown ipa_id, path, class, etc."""


mcp = MCPServer(
    name="iosdeob",
    instructions=(
        "Static analysis of iOS .ipa and Android .apk/.aab files. iOS tools cover file "
        "browsing, Objective-C class/method metadata, and on-demand ARM64 disassembly "
        "+ Ghidra decompilation: upload_ipa -> list_classes/list_functions -> "
        "get_class or get_function_detail. Android tools cover file browsing, the "
        "parsed AndroidManifest.xml, DEX class/method/field metadata, and on-demand "
        "JADX Java + apktool smali decompilation: upload_apk -> "
        "list_android_classes/get_android_manifest -> get_android_class -> "
        "decompile_android_class. Use the *_android_* / apk tools for .apk scans and "
        "the iOS-named tools for .ipa scans. Use list_elf_members, get_elf_info, list_native_functions, disassemble_native and get_elf_strings for Android native ELF libraries. Use list_mobile_scans and find_latest_app_pair to select mobile scans, compare_scans for masked cross-platform diffs, and get_protection_profile to inspect observed protection indicators. Use scan_secrets, inventory_endpoints and inventory_tls_pins for static security inventories. Use get_artifact_metadata, get_archive_manifest and download_artifact for uploaded archives on either platform. Follow next_cursor to page file listings. Use search_artifact for regex or literal searches, search_strings for presets, find_high_entropy_blobs for opaque candidates, and read_binary_slice for precise byte evidence. Use list_symbol_files, parse_symbols, summarize_debug_exposure and symbolicate for shipped debug artifacts and build-matched source lines. Use get_android_manifest_xml, get_android_resources, read_android_resource_xml and verify_android_signature for package security; on iOS use get_provisioning_profile, get_ios_package_security, search_plists and decode_plist_value. Use get_flutter_info, list_flutter_functions, get_flutter_function and list_flutter_strings for Flutter AOT snapshots on either platform. Use list_macho_members, get_macho_info and inspect_code_signature "
        "to inspect the architecture, UUID, exact hashes and signing metadata of any uploaded Mach-O member. "
        "For an embedded framework, dylib or extension, pass its member path to list_functions and get_function_detail; "
        "reuse the returned architecture and slice_offset with its image VM address so analyses stay scoped to that binary. "
        "The two sets are separate because the "
        "underlying analyzers and output formats differ. WebDeOb tools read saved captures and "
        "report on API references, runtime requests, and possible credential exposures. "
        "For an automated crash investigation, use investigate_ios_crash(bundle_id=...) first; tell the user to open the app when it returns a capture_id, then call the same tool with capture_id until it completes. "
        "For a request to capture an iPhone app's logs by bundle ID, call start_iphone_log_capture first, "
        "tell the user to open the app once the capture is active, then call search_iphone_logs with wait_seconds=20 and repeat if needed. "
        "For previous iPhone logs, use list_iphone_log_captures with the bundle ID and search the requested capture ID. "
        "Search errors and nearby unfiltered log entries for evidence. If the app crashes, use triage_ios_crash with the capture ID "
        "to select the matching report, find the uploaded IPA by exact Mach-O UUID, resolve its faulting function and decompile relevant code. "
        "Use compare_installed_app to compare the USB-installed binary against an uploaded IPA when device filesystem access is available. "
        "For a local .ips/.crash file, triage_ios_crash accepts report_path. Stop_iphone_log_capture once reproduction is complete if it is still running. "
        "Use the observed log evidence to explain likely causes; do not invent a cause if nothing was captured. "
        "Static uploads are analyzed without executing them, and log collection only observes the user's USB device. "
        "FairPlay-encrypted (straight-from-App-"
        "Store) IPAs won't parse correctly — use a dev-signed/ad-hoc/decrypted build."
    ),
)


def _get(path: str, **kwargs) -> Any:
    resp = requests.get(f"{API_BASE}{path}", timeout=30, **kwargs)
    if resp.status_code == 404:
        raise NotFoundError(resp)
    resp.raise_for_status()
    return resp.json()


def _post(path: str, **kwargs) -> Any:
    resp = requests.post(f"{API_BASE}{path}", timeout=30, **kwargs)
    if resp.status_code == 404:
        raise NotFoundError(resp)
    resp.raise_for_status()
    return resp.json()


def _not_found_returns(message: str):
    """Return structured backend errors from API-backed tools."""

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except NotFoundError as exc:
                return api_error(exc, message)
            except (requests.RequestException, ValueError, TimeoutError) as exc:
                return api_error(exc)

        return wrapper

    return decorator


def _flatten_tree(nodes: list[dict], out: list[dict]) -> list[dict]:
    for n in nodes:
        out.append(
            {
                "path": n["path"],
                "name": n["name"],
                "kind": n["kind"],
                "size_bytes": n.get("size_bytes"),
                "is_main_binary": n.get("is_main_binary", False),
            }
        )
        if n["kind"] == "dir":
            _flatten_tree(n["children"], out)
    return out


def _page_tree(tree, query, limit, cursor, path, glob, recursive):
    # Deduplicate paths and use a stable sort order for all pages.
    by_path = {item["path"]: item for item in _flatten_tree(tree, [])}
    prefix = path.rstrip("/") + "/" if path else ""
    items = []
    for name, item in sorted(by_path.items()):
        if prefix and not name.startswith(prefix):
            continue
        if not recursive and "/" in name[len(prefix):]:
            continue
        if query and query.lower() not in name.lower() and query.lower() not in item["name"].lower():
            continue
        if glob and not fnmatchcase(name, glob):
            continue
        items.append(item)
    if cursor < 0:
        return {"error": "cursor must be non-negative"}
    limit = max(1, min(limit, MAX_LIST_LIMIT))
    page = items[cursor:cursor + limit]
    end = cursor + len(page)
    return {"total_matches": len(items), "returned_count": len(page),
            "truncated": end < len(items), "results": page,
            "next_cursor": end if end < len(items) else None}


def _paginate(items: list[Any], limit: int) -> dict:
    limit = max(1, min(limit, MAX_LIST_LIMIT))
    return {
        "total_matches": len(items),
        "returned_count": min(len(items), limit),
        "truncated": len(items) > limit,
        "results": items[:limit],
    }


@mcp.tool()
@_not_found_returns("IPA scan not found.")
def upload_ipa(file_path: str, wait: bool = True, timeout_seconds: int = 300) -> dict:
    """Upload a local .ipa file to iOSDeOb for static analysis.

    Args:
        file_path: Absolute path to the .ipa file on this machine.
        wait: If True (default), block until extraction finishes (or fails/times out)
            and return the final scan status. If False, return immediately with the
            new scan's id and status "pending" — check back later with get_scan_info.
        timeout_seconds: Max time to wait for extraction when wait=True.

    Returns the scan record: {id, original_filename, size_bytes, status, error_message}.
    `status` becomes "ready" once file_tree/classes/functions/plists are queryable.
    """
    path = Path(file_path).expanduser()
    if not path.is_file():
        return {"error": f"File not found: {path}"}
    if path.suffix.lower() != ".ipa":
        return {"error": f"Not a .ipa file: {path}"}

    with open(path, "rb") as f:
        resp = requests.post(
            f"{API_BASE}/ipas/upload",
            files={"file": (path.name, f, "application/octet-stream")},
            timeout=120,
        )
    resp.raise_for_status()
    ipa = resp.json()

    if not wait:
        return ipa

    ipa_id = ipa["id"]
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        info = _get(f"/ipas/{ipa_id}")
        if info["status"] in ("ready", "failed"):
            return info
        time.sleep(2)
    return {**ipa, "status": "timeout", "note": "Still processing; call get_scan_info later."}


@mcp.tool()
@_not_found_returns("Could not list IPA scans.")
def list_scans(app_name: str | None = None, bundle: str | None = None, version: str | None = None,
               since: str | None = None, status: str | None = None, limit: int | None = None,
               platform: Literal["ios", "android"] = "ios") -> list[dict] | dict:
    """List uploaded mobile scans, defaulting to iOS, newest first. Filter
    by app name, bundle/package, exact version, ISO timestamp, status and limit."""
    collection = "/ipas" if platform == "ios" else "/apks"
    identity_key = "bundle" if platform == "ios" else "package"
    return _get(collection, params={"app_name": app_name, identity_key: bundle, "version": version,
                                    "since": since, "status": status, "limit": limit})


@mcp.tool()
@_not_found_returns("Scan not found.")
def get_scan_info(ipa_id: str) -> dict:
    """Get a scan's status plus its extraction job history (progress, errors)."""
    ipa = _get(f"/ipas/{ipa_id}")
    ipa["jobs"] = _get(f"/ipas/{ipa_id}/jobs")
    return ipa


@mcp.tool()
@_not_found_returns("Scan not found.")
def list_files(ipa_id: str, query: str | None = None, limit: int = DEFAULT_LIST_LIMIT,
                    cursor: int = 0, path: str | None = None, glob: str | None = None,
                    recursive: bool = True) -> dict:
    """List archive tree entries, including implicit directories. Filter by a
    case-insensitive substring, archive-relative directory path, or case-sensitive
    glob. Set recursive=False for immediate children only. Follow next_cursor
    with the same filters until it is null. Use get_archive_manifest for raw ZIP entries."""
    tree = _get(f"/ipas/{ipa_id}/tree")
    return _page_tree(tree, query, limit, cursor, path, glob, recursive)


@mcp.tool()
@_not_found_returns("Scan or file not found.")
def read_file(ipa_id: str, path: str) -> dict:
    """Read one file's content from the bundle (path as returned by list_files).
    Text and plist files come back in full (plists as parsed JSON); large or
    binary files come back as a hex preview of the first bytes plus metadata
    rather than the full content. Image bytes are never returned here — use the
    web UI to view images."""
    resp = requests.get(f"{API_BASE}/ipas/{ipa_id}/file", params={"path": path}, timeout=30)
    if resp.status_code == 404:
        return api_error(NotFoundError(resp), "File not found in this scan's bundle.")
    resp.raise_for_status()
    data = resp.json()
    if data.get("kind") == "image":
        return {
            "path": path,
            "kind": "image",
            "size_bytes": data.get("size_bytes"),
            "mime_guess": data.get("mime_guess"),
            "note": "Image content omitted from MCP responses; open it in the iOSDeOb web UI to view it.",
        }
    data.pop("image_base64", None)
    return data


@mcp.tool()
@_not_found_returns("Scan not found.")
def get_info_plist(ipa_id: str) -> dict:
    """Get the app's parsed Info.plist (bundle id, version, permissions usage
    strings, URL schemes, etc.)."""
    for p in _get(f"/ipas/{ipa_id}/plists"):
        if p["kind"] == "info":
            return p["parsed"]
    return {"error": "Info.plist not found — is the scan still processing?"}


@mcp.tool()
@_not_found_returns("Scan not found.")
def get_entitlements(ipa_id: str) -> dict:
    """Get the main binary's code-signing entitlements (app groups, keychain
    access groups, associated domains, capabilities, etc.)."""
    for p in _get(f"/ipas/{ipa_id}/plists"):
        if p["kind"] == "entitlements":
            return p["parsed"]
    return {"error": "No entitlements found for this binary."}


@mcp.tool()
@_not_found_returns("Scan not found.")
def list_classes(ipa_id: str, query: str | None = None, limit: int = DEFAULT_LIST_LIMIT) -> dict:
    """Search Objective-C classes by (substring, case-insensitive) name. Returns
    a compact summary per class — use get_class for the full method/property list
    of one specific class."""
    resp = _get(f"/ipas/{ipa_id}/classes")
    classes = resp["classes"]
    if query:
        q = query.lower()
        classes = [c for c in classes if q in c["name"].lower()]

    summarized = [
        {
            "name": c["name"],
            "superclass": c.get("superclass"),
            "protocols": c.get("protocols", []),
            "instance_method_count": len(c.get("instance_methods", [])),
            "class_method_count": len(c.get("class_methods", [])),
            "property_count": len(c.get("properties", [])),
        }
        for c in classes
    ]
    page = _paginate(summarized, limit)
    page["warnings"] = resp.get("warnings", [])
    return page


@mcp.tool()
@_not_found_returns("Scan not found.")
def get_class(ipa_id: str, class_name: str) -> dict:
    """Get one Objective-C class's full interface: superclass, protocols, ivars
    (with offsets), properties (with attributes), and every method (selector,
    type encoding, and its address — feed that address into get_function_detail
    to see what the method's code actually does)."""
    for c in _get(f"/ipas/{ipa_id}/classes")["classes"]:
        if c["name"] == class_name:
            return c
    return {"error": f"Class {class_name!r} not found in this scan."}


def _member_analysis(ipa_id: str, body: dict, params: dict, deadline: float) -> dict:
    endpoint = f"{API_BASE}/ipas/{quote(ipa_id, safe='')}/macho-analysis"
    job_id = None
    while time.monotonic() < deadline:
        try:
            timeout = min(30, max(1, deadline - time.monotonic()))
            if job_id is None:
                response = requests.post(endpoint, json=body, params=params, timeout=timeout)
            else:
                response = requests.get(f"{endpoint}/{job_id}", params=params, timeout=timeout)
            if not response.ok:
                try:
                    error = response.json().get("detail")
                except ValueError:
                    error = None
                return {"error": error or f"Mach-O analysis API returned HTTP {response.status_code}"}
            state = response.json()
        except (requests.RequestException, ValueError) as exc:
            return {"error": f"Could not read Mach-O member analysis: {exc}"}
        if state.get("status") == "done":
            return state["result"]
        if state.get("status") == "failed":
            return {"error": state.get("error") or "Mach-O member analysis failed", "job_id": state.get("job_id")}
        job_id = state.get("job_id")
        if not job_id:
            return {"error": "Failed to enqueue Mach-O member analysis"}
        time.sleep(1)
    return {"error": "Timed out waiting for Mach-O member analysis; repeat the request to read the cached result when ready.", "job_id": job_id}


@mcp.tool()
@_not_found_returns("Scan not found.")
def list_functions(ipa_id: str, query: str | None = None, limit: int = DEFAULT_LIST_LIMIT,
                   member: str | None = None, architecture: str | None = None, slice_offset: int | None = None,
                   offset: int = 0, timeout_seconds: int = 90, retry: bool = False) -> dict:
    """Search functions by name (case-insensitive). With no member or architecture,
    retain the existing main executable and Flutter scan index. Specify a Mach-O
    archive member from list_macho_members (or a path relative to the main .app)
    to analyze an embedded framework, dylib, or extension lazily, including
    symbols, Objective-C methods and unnamed LC_FUNCTION_STARTS entries. Select
    architecture or slice_offset to target a particular universal slice. The
    returned addresses are that specific image's unslid Mach-O VM addresses;
    reuse the returned member, architecture and slice_offset for decompilation.
    Use offset/next_offset for pagination and retry=True to retry a failed index.
    """
    if member is not None or architecture is not None or slice_offset is not None:
        return _member_analysis(ipa_id, {"member": member, "architecture": architecture, "slice_offset": slice_offset,
                                        "retry": retry},
                                {"query": query or "", "limit": max(1, min(limit, MAX_LIST_LIMIT)), "offset": max(0, offset)},
                                time.monotonic() + max(1, timeout_seconds))
    functions = _get(f"/ipas/{ipa_id}/functions")
    if query:
        q = query.lower()
        functions = [f for f in functions if q in f["name"].lower()
                     or any(q in alias.lower() for alias in f.get("aliases", []))]
    offset = max(0, offset)
    page = _paginate(functions[offset:], limit)
    page.update(total_matches=len(functions), offset=offset,
                next_offset=offset + page["returned_count"] if offset + page["returned_count"] < len(functions) else None)
    return page


@mcp.tool()
@_not_found_returns("Scan not found.")
def get_function_detail(
    ipa_id: str,
    address: int,
    include_assembly: bool = False,
    timeout_seconds: int = 90,
    member: str | None = None,
    architecture: str | None = None,
    slice_offset: int | None = None,
    retry: bool = False,
) -> dict:
    """Disassemble and decompile a function using radare2 and Ghidra. Pass the
    member, architecture and slice_offset returned by list_functions to analyze
    an embedded framework, dylib, extension, or exact main executable slice.
    An address within an indexed function resolves to its start; member and
    architecture isolate caches and caller names even when addresses overlap.
    Without member/architecture/slice_offset, the legacy main and Flutter
    disassembly path remains available. Addresses are unslid image VM addresses.

    Returns name, size, signature, decompiled_code, calls_out and callers_in.
    Set include_assembly=True for the instruction listing. For an embedded
    member, retry=True retries a failed analysis. Direct caller scanning covers
    ARM64 direct branches; indirect calls are not resolved by that scan.
    """
    if member is not None or architecture is not None or slice_offset is not None:
        deadline = time.monotonic() + max(1, timeout_seconds)
        selection = {"member": member, "architecture": architecture, "slice_offset": slice_offset, "retry": retry}
        # Index first so a raw address inside a stripped function and names in
        # its call graph are resolved against the selected image.
        index = _member_analysis(ipa_id, selection, {"limit": 1}, deadline)
        if "error" in index:
            return index
        result = _member_analysis(ipa_id, {"member": index["member"], "architecture": index["architecture"],
                                           "slice_offset": index["slice_offset"], "address": address, "retry": retry}, {}, deadline)
        if "error" not in result:
            result["requested_address"] = address
            if not include_assembly:
                result.pop("ops", None)
        return result
    body = _post(f"/ipas/{ipa_id}/disasm", json={"address": address})

    if body.get("cached") and body.get("result"):
        result = body["result"]
    else:
        job_id = body.get("job_id")
        if not job_id:
            return {"error": "Failed to enqueue disassembly job."}
        deadline = time.time() + timeout_seconds
        result = None
        while time.time() < deadline:
            job = _get(f"/jobs/{job_id}")
            if job["status"] == "done":
                result = _get(f"/ipas/{ipa_id}/disasm/{address}")
                break
            if job["status"] == "failed":
                return {"error": job.get("error_message") or "Disassembly failed."}
            time.sleep(1)
        if result is None:
            return {"error": "Timed out waiting for disassembly.", "job_id": job_id}

    if not include_assembly:
        result.pop("ops", None)
    return result


# ---------------------------------------------------------------------------
# AndroidDeOb (.apk)
# ---------------------------------------------------------------------------


def _android_class_path(apk_id: str, class_name: str) -> str:
    # Dotted JVM names are safe as one path segment, but '$' (nested classes),
    # spaces and other characters must be percent-encoded for the API route.
    return f"/apks/{apk_id}/classes/{quote(class_name, safe='')}"


@mcp.tool()
@_not_found_returns("Android scan not found.")
def upload_apk(file_path: str, wait: bool = True, timeout_seconds: int = 600) -> dict:
    """Upload a local .apk or .aab file to AndroidDeOb for static analysis.

    Args:
        file_path: Absolute path to the .apk or .aab file on this machine.
        wait: If True (default), block until extraction/parsing finishes (or
            fails/times out) and return the final scan status. If False, return
            immediately with the new scan's id and status "pending" — check back
            later with get_android_scan_info.
        timeout_seconds: Max time to wait when wait=True.

    Returns the scan record: {id, original_filename, size_bytes, status,
    error_message, app_name, package_name, version_name, ...}. `status` becomes
    "ready" once file_tree/manifest/classes are queryable.
    """
    path = Path(file_path).expanduser()
    if not path.is_file():
        return {"error": f"File not found: {path}"}
    if path.suffix.lower() not in {".apk", ".aab"}:
        return {"error": f"Expected an APK or AAB file: {path}"}

    with open(path, "rb") as f:
        resp = requests.post(
            f"{API_BASE}/apks/upload",
            files={"file": (path.name, f, "application/vnd.android.package-archive")},
            timeout=300,
        )
    resp.raise_for_status()
    apk = resp.json()

    if not wait:
        return apk

    apk_id = apk["id"]
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        info = _get(f"/apks/{apk_id}")
        if info["status"] in ("ready", "failed"):
            return info
        time.sleep(2)
    return {**apk, "status": "timeout", "note": "Still processing; call get_android_scan_info later."}


@mcp.tool()
@_not_found_returns("Could not list Android scans.")
def list_android_scans(app_name: str | None = None, package: str | None = None, version: str | None = None,
                       since: str | None = None, status: str | None = None, limit: int | None = None,
                       platform: Literal["ios", "android"] = "android") -> list[dict] | dict:
    """List uploaded mobile scans, defaulting to Android, newest first.
    Filter by app name, package/bundle, exact version, ISO timestamp, status and limit."""
    collection = "/apks" if platform == "android" else "/ipas"
    identity_key = "package" if platform == "android" else "bundle"
    return _get(collection, params={"app_name": app_name, identity_key: package, "version": version,
                                    "since": since, "status": status, "limit": limit})


@mcp.tool()
@_not_found_returns("Android scan not found.")
def get_android_scan_info(apk_id: str, include_security: bool = True) -> dict:
    """Get Android scan status, job history, package manifest security flags
    and verified signer fingerprints. Complete missing security metadata for
    a ready scan; use include_security=False for a quick status-only request."""
    apk = _get(f"/apks/{apk_id}")
    if include_security and apk.get("status") == "ready" and "security_manifest_available" in apk:
        warnings = []
        if not apk.get("security_manifest_available"):
            result = package_manifest(apk_id, timeout_seconds=60)
            if "error" in result:
                warnings.append(result["error"])
        if not apk.get("signature_checked"):
            result = package_signature(apk_id, timeout_seconds=60)
            if "error" in result:
                warnings.append(result["error"])
        apk = _get(f"/apks/{apk_id}")
        if warnings:
            apk["security_warnings"] = warnings
    apk["jobs"] = _get(f"/apks/{apk_id}/jobs")
    return apk


@mcp.tool()
@_not_found_returns("Android scan not found.")
def list_android_files(apk_id: str, query: str | None = None, limit: int = DEFAULT_LIST_LIMIT,
                    cursor: int = 0, path: str | None = None, glob: str | None = None,
                    recursive: bool = True) -> dict:
    """List archive tree entries, including implicit directories. Filter by a
    case-insensitive substring, archive-relative directory path, or case-sensitive
    glob. Set recursive=False for immediate children only. Follow next_cursor
    with the same filters until it is null. Use get_archive_manifest for raw ZIP entries."""
    tree = _get(f"/apks/{apk_id}/tree")
    return _page_tree(tree, query, limit, cursor, path, glob, recursive)


@mcp.tool()
@_not_found_returns("Android scan not found.")
def read_android_file(apk_id: str, path: str) -> dict:
    """Read one file's content from the APK (path as returned by
    list_android_files). Text/XML/JSON files come back in full, large or binary
    files as a hex preview of the first bytes plus metadata. Image bytes are
    never returned here — use the web UI to view images. For AndroidManifest.xml
    prefer get_android_manifest, which returns the decoded/parsed form."""
    resp = requests.get(f"{API_BASE}/apks/{apk_id}/file", params={"path": path}, timeout=30)
    if resp.status_code == 404:
        return api_error(NotFoundError(resp), "File not found in this APK (or scan not found).")
    resp.raise_for_status()
    data = resp.json()
    if data.get("kind") == "image":
        return {
            "path": path,
            "kind": "image",
            "size_bytes": data.get("size_bytes"),
            "mime_guess": data.get("mime_guess"),
            "note": "Image content omitted from MCP responses; open it in the AndroidDeOb web UI to view it.",
        }
    data.pop("image_base64", None)
    return data


@mcp.tool()
@_not_found_returns("Android scan not found.")
def get_android_manifest(apk_id: str) -> dict:
    """Get the parsed AndroidManifest.xml: package, app name, version, min/target
    SDK, permissions, main activity, and activities/services/receivers/providers/
    features/libraries. The scan must be ready (or at least past the manifest
    phase)."""
    return _get(f"/apks/{apk_id}/manifest")


@mcp.tool()
@_not_found_returns("Android scan not found.")
def list_android_classes(
    apk_id: str,
    query: str | None = None,
    limit: int = DEFAULT_LIST_LIMIT,
    offset: int = 0,
) -> dict:
    """Search the APK's DEX classes by (substring, case-insensitive) name. Returns
    a compact summary per class — use get_android_class for the full method/field
    list of one specific class. Filtering/paging is done server-side, so this stays
    fast even on 50k+ class multidex APKs."""
    params: dict[str, Any] = {
        "limit": max(1, min(limit, MAX_LIST_LIMIT)),
        "offset": max(0, offset),
    }
    if query:
        params["query"] = query
    resp = _get(f"/apks/{apk_id}/classes", params=params)

    summarized = [
        {
            "name": c["name"],
            "superclass": c.get("superclass"),
            "access_flags": c.get("access_flags"),
            "interfaces": c.get("interfaces", []),
            "method_count": len(c.get("methods", [])),
            "field_count": len(c.get("fields", [])),
        }
        for c in resp["classes"]
    ]
    return {
        "total_matches": resp.get("total_matches", len(summarized)),
        "returned_count": resp.get("returned_count", len(summarized)),
        "truncated": resp.get("truncated", False),
        "results": summarized,
        "warnings": resp.get("warnings", []),
    }


@mcp.tool()
@_not_found_returns("Android scan or class not found.")
def get_android_class(apk_id: str, class_name: str) -> dict:
    """Get one DEX class's full metadata: superclass, interfaces, access flags,
    and every method (name, descriptor, access flags) and field. Use a dotted name
    as returned by list_android_classes (e.g. com.example.Foo$Inner)."""
    return _get(_android_class_path(apk_id, class_name))


@mcp.tool()
@_not_found_returns("Android scan or class not found.")
def decompile_android_class(apk_id: str, class_name: str, timeout_seconds: int = 360) -> dict:
    """Decompile one DEX class on demand and return both JADX-decompiled Java and
    apktool smali: {class_name, java_code, java_error, smali_code, smali_error,
    truncated}. The result is cached, so repeat calls are instant. JADX only
    processes the requested class; the smali side costs a full dex disassembly on
    the first class you open (usually well under a minute)."""
    body = _post(f"{_android_class_path(apk_id, class_name)}/decompile")

    if body.get("cached") and body.get("result"):
        return body["result"]

    job_id = body.get("job_id")
    if not job_id:
        return {"error": "Failed to enqueue Android decompilation job."}

    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        job = _get(f"/android-jobs/{job_id}")
        if job["status"] == "done":
            return _get(f"{_android_class_path(apk_id, class_name)}/source")
        if job["status"] == "failed":
            return {"error": job.get("error_message") or "Android decompilation failed."}
        time.sleep(1)
    return {"error": "Timed out waiting for Android decompilation.", "job_id": job_id}


def _flutter_result(apk_id: str, member: str, address: int | None = None,
                    timeout_seconds: int = 120):
    deadline = time.monotonic() + max(1, timeout_seconds)
    while time.monotonic() < deadline:
        response = requests.post(f"{API_BASE}/apks/{quote(apk_id, safe='')}/flutter",
                                 json={"member": member, "address": address},
                                 timeout=min(30, max(1, deadline - time.monotonic())))
        response.raise_for_status()
        state = response.json()
        if not state.get("pending"):
            return state["result"]
        time.sleep(1)
    raise TimeoutError("Flutter analysis is still running. Repeat the request to retrieve it.")


@mcp.tool()
@_not_found_returns("Android scan or Flutter library not found.")
def list_android_flutter_functions(
    apk_id: str, member: str, query: str = "", limit: int = DEFAULT_LIST_LIMIT, offset: int = 0,
) -> dict:
    """Search Flutter AOT functions by name or hex address. Find the full library
    path with list_android_files(query="libapp.so"), then pass it as member.
    APK example: lib/arm64-v8a/libapp.so. AAB example: base/lib/arm64-v8a/libapp.so.
    """
    entries = _flutter_result(apk_id, member)
    needle = query.strip().lower()
    if needle:
        entries = [fn for fn in entries if needle in fn["name"].lower() or needle in hex(fn["address"])
                   or any(needle in alias.lower() for alias in fn.get("aliases", []))]
    offset = max(0, offset)
    page = _paginate(entries[offset:], limit)
    page.update(member=member, total_matches=len(entries), offset=offset)
    return page


@mcp.tool()
@_not_found_returns("Android scan or Flutter library not found.")
def get_android_flutter_function(apk_id: str, member: str, address: int, include_assembly: bool = False) -> dict:
    """Get pseudo-C and direct references for an address from list_android_flutter_functions.
    Supply the same member path and architecture used to list functions.
    """
    result = _flutter_result(apk_id, member, address)
    if not include_assembly:
        result.pop("ops", None)
    return result


register_artifact_tools(mcp, API_BASE)
register_debug_symbol_tools(mcp, API_BASE)
register_security_inventory_tools(mcp, API_BASE)
register_mobile_workflow_tools(mcp, API_BASE)
register_elf_tools(mcp, API_BASE)
register_flutter_tools(mcp, API_BASE, _member_analysis, _flutter_result)
package_manifest, package_signature = register_package_security_tools(mcp, API_BASE)
register_webdeob_tools(mcp, API_BASE)
register_iphone_log_tools(mcp)
register_macho_tools(mcp, API_BASE)
triage_crash = register_crash_triage_tools(mcp, API_BASE, _member_analysis)
compare_app = register_installed_app_tools(mcp, API_BASE)
register_crash_investigation_tools(mcp, triage_crash, compare_app)


if __name__ == "__main__":
    mcp.run()
