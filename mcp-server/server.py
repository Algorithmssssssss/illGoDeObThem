"""MCP server for iOSDeOb / AndroidDeOb — lets an MCP-compatible AI client
(Claude Code, Claude Desktop, etc.) upload an .ipa or .apk to the analysis
stack and query its file tree, classes, functions, manifest, and — most
importantly — decompiled code (Ghidra pseudo-C on iOS, JADX Java + apktool
smali on Android), so the model can reason about what the app actually does.

Runs directly on the host (not inside Docker) over the stdio transport, and
talks to the already-running docker-compose stack's public API port. Start
the stack first (`docker compose up -d` in the project root), then register
this script's interpreter + path with your MCP client (e.g. `claude mcp add`,
or the mcpServers block in claude_desktop_config.json).
"""

import functools
import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import requests
from mcp.server.mcpserver import MCPServer

from webdeob_tools import register_webdeob_tools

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
        "the iOS-named tools for .ipa scans; the two sets are separate because the "
        "underlying analyzers and output formats differ. WebDeOb tools read saved captures and "
        "report on API references, runtime requests, and possible credential exposures. Only static analysis is "
        "performed; nothing is ever executed. FairPlay-encrypted (straight-from-App-"
        "Store) IPAs won't parse correctly — use a dev-signed/ad-hoc/decrypted build."
    ),
)


def _get(path: str, **kwargs) -> Any:
    resp = requests.get(f"{API_BASE}{path}", timeout=30, **kwargs)
    if resp.status_code == 404:
        raise NotFoundError(path)
    resp.raise_for_status()
    return resp.json()


def _post(path: str, **kwargs) -> Any:
    resp = requests.post(f"{API_BASE}{path}", timeout=30, **kwargs)
    if resp.status_code == 404:
        raise NotFoundError(path)
    resp.raise_for_status()
    return resp.json()


def _not_found_returns(message: str):
    """Converts a NotFoundError raised anywhere inside the wrapped tool into a
    clean {"error": ...} result instead of letting an HTTP exception/traceback
    reach the MCP client (e.g. for a made-up ipa_id, path, or class name)."""

    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except NotFoundError:
                return {"error": message}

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


def _paginate(items: list[Any], limit: int) -> dict:
    limit = max(1, min(limit, MAX_LIST_LIMIT))
    return {
        "total_matches": len(items),
        "returned_count": min(len(items), limit),
        "truncated": len(items) > limit,
        "results": items[:limit],
    }


@mcp.tool()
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
def list_scans() -> list[dict]:
    """List every .ipa previously uploaded to iOSDeOb, most recent first."""
    return _get("/ipas")


@mcp.tool()
@_not_found_returns("Scan not found.")
def get_scan_info(ipa_id: str) -> dict:
    """Get a scan's status plus its extraction job history (progress, errors)."""
    ipa = _get(f"/ipas/{ipa_id}")
    ipa["jobs"] = _get(f"/ipas/{ipa_id}/jobs")
    return ipa


@mcp.tool()
@_not_found_returns("Scan not found.")
def list_files(ipa_id: str, query: str | None = None, limit: int = DEFAULT_LIST_LIMIT) -> dict:
    """List files in the unzipped .ipa bundle, optionally filtered by a substring
    match on name or path (case-insensitive). Use this to find e.g. Info.plist,
    specific storyboards/nibs, embedded frameworks, or resource files."""
    tree = _get(f"/ipas/{ipa_id}/tree")
    flat = _flatten_tree(tree, [])
    if query:
        q = query.lower()
        flat = [n for n in flat if q in n["path"].lower() or q in n["name"].lower()]
    return _paginate(flat, limit)


@mcp.tool()
def read_file(ipa_id: str, path: str) -> dict:
    """Read one file's content from the bundle (path as returned by list_files).
    Text and plist files come back in full (plists as parsed JSON); large or
    binary files come back as a hex preview of the first bytes plus metadata
    rather than the full content. Image bytes are never returned here — use the
    web UI to view images."""
    resp = requests.get(f"{API_BASE}/ipas/{ipa_id}/file", params={"path": path}, timeout=30)
    if resp.status_code == 404:
        return {"error": "File not found in this scan's bundle."}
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


@mcp.tool()
@_not_found_returns("Scan not found.")
def list_functions(ipa_id: str, query: str | None = None, limit: int = DEFAULT_LIST_LIMIT) -> dict:
    """Search known functions by (substring, case-insensitive) name — covers every
    Objective-C method (formatted like -[ClassName selector:]) plus named C
    symbols and Flutter AOT entries from App.framework. Dart names and aliases
    are read from snapshot metadata when present. Functions
    with no retained symbol and no ObjC metadata won't appear here, but can still
    be reached by address via get_function_detail if you find their address some
    other way (e.g. as a call target inside another function's disassembly)."""
    functions = _get(f"/ipas/{ipa_id}/functions")
    if query:
        q = query.lower()
        functions = [f for f in functions if q in f["name"].lower()
                     or any(q in alias.lower() for alias in f.get("aliases", []))]
    return _paginate(functions, limit)


@mcp.tool()
@_not_found_returns("Scan not found.")
def get_function_detail(
    ipa_id: str,
    address: int,
    include_assembly: bool = False,
    timeout_seconds: int = 90,
) -> dict:
    """Disassemble and decompile one function by address (from list_functions,
    get_class's method addresses, or a calls_out/callers_in address from a
    previous get_function_detail call). Runs radare2 + the Ghidra decompiler
    on demand for just this function (fast — a couple of seconds even on huge
    binaries) and caches the result, so repeat calls for the same address are
    instant.

    Returns: name, size, signature, decompiled_code (Ghidra's pseudo-C — this is
    the main thing to read to understand what the function does), calls_out
    (direct calls this function makes, with resolved names where known),
    callers_in (direct callers found by scanning for BL instructions — this
    misses Objective-C message sends, i.e. most ObjC-to-ObjC calls, since those
    dispatch dynamically via objc_msgSend rather than a direct branch).

    Set include_assembly=True to also get the raw ARM64 instruction listing
    (omitted by default since decompiled_code is usually what you actually want
    and the raw listing can be long).
    """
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
def list_android_scans() -> list[dict]:
    """List every APK or AAB previously uploaded to AndroidDeOb, most recent first."""
    return _get("/apks")


@mcp.tool()
@_not_found_returns("Android scan not found.")
def get_android_scan_info(apk_id: str) -> dict:
    """Get an Android scan's status plus its analysis/decompilation job history."""
    apk = _get(f"/apks/{apk_id}")
    apk["jobs"] = _get(f"/apks/{apk_id}/jobs")
    return apk


@mcp.tool()
@_not_found_returns("Android scan not found.")
def list_android_files(apk_id: str, query: str | None = None, limit: int = DEFAULT_LIST_LIMIT) -> dict:
    """List files inside the APK archive, optionally filtered by a substring
    match on name or path (case-insensitive). Use this to find AndroidManifest.xml,
    classes*.dex, native libs under lib/, assets, res/, etc."""
    tree = _get(f"/apks/{apk_id}/tree")
    flat = _flatten_tree(tree, [])
    if query:
        q = query.lower()
        flat = [n for n in flat if q in n["path"].lower() or q in n["name"].lower()]
    return _paginate(flat, limit)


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
        try:
            detail = resp.json().get("detail")
        except ValueError:
            detail = None
        return {"error": detail or "File not found in this APK (or scan not found)."}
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


def _flutter_result(apk_id: str, member: str, address: int | None = None):
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        response = _post(f"/apks/{apk_id}/flutter", json={"member": member, "address": address})
        if not response.get("pending"):
            return response["result"]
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


register_webdeob_tools(mcp, API_BASE)


if __name__ == "__main__":
    mcp.run()
