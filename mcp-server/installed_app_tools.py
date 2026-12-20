"""MCP tools for inspecting and comparing installed package bytes."""

import os
import time
from urllib.parse import quote

import requests

_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}


def _host(action, body, timeout=120):
    port = int(os.environ.get("DEVICE_SERVER_PORT", "5577"))
    try:
        with requests.Session() as session:
            session.trust_env = False
            response = session.post(f"http://127.0.0.1:{port}/iphone-logs/installed/{action}", json=body, timeout=timeout)
        if response.status_code == 404:
            return {"error": "Restart ./run-host-services.sh 2 to enable installed-app inspection."}
        data = response.json()
        if not response.ok:
            return {"error": data.get("error") or f"USB host returned HTTP {response.status_code}"}
        return data
    except (requests.RequestException, ValueError) as exc:
        return {"error": f"USB host unavailable: {exc}. Check the host service and trusted USB connection."}


def _relative_member(path):
    parts = path.split("/")
    for index, part in enumerate(parts):
        if part.endswith(".app") and index + 1 < len(parts):
            return "/".join(parts[index + 1:])
    return None


def _identity_diff(installed, uploaded):
    fields = ("identifier", "team_id", "cdhash", "adhoc", "entitlements", "der_entitlements", "signature_sha256")
    changes = {key: {"installed": installed.get(key), "uploaded": uploaded.get(key)} for key in fields if installed.get(key) != uploaded.get(key)}
    def slots(image):
        return {str(slot["slot"]): {"name": slot["name"], "sha256": slot["sha256"]} for slot in image.get("slots", [])}
    left, right = slots(installed), slots(uploaded)
    slot_changes = [{"slot": key, "installed": left.get(key), "uploaded": right.get(key)} for key in sorted(left.keys() | right.keys()) if left.get(key) != right.get(key)]
    def identity(image):
        return sorted((item.get("certificate_sha256") or "", item.get("common_name") or "") for item in (image.get("cms") or {}).get("signing_identities", []))
    return {"architecture": installed["architecture"], "installed_uuid": installed.get("uuid"), "uploaded_uuid": uploaded.get("uuid"),
            "uuid_equal": installed.get("uuid") == uploaded.get("uuid") if installed.get("uuid") and uploaded.get("uuid") else None,
            "sha256_equal": installed.get("sha256") == uploaded.get("sha256") if installed.get("sha256") and uploaded.get("sha256") else None,
            "installed_sha256": installed.get("sha256"), "uploaded_sha256": uploaded.get("sha256"),
            "signature_metadata_complete": installed.get("signature_status") in ("present", "unsigned") and uploaded.get("signature_status") in ("present", "unsigned"),
            "signature_changes": changes, "slot_changes": slot_changes,
            "signing_identities_equal": identity(installed) == identity(uploaded),
            "installed_signing_identities": identity(installed), "uploaded_signing_identities": identity(uploaded)}


def compare_binaries(installed, uploaded):
    remaining = list(uploaded["architectures"])
    comparisons = []
    unmatched = []
    for image in installed["architectures"]:
        matches = [candidate for candidate in remaining if candidate["architecture"] == image["architecture"] and image.get("uuid") and candidate.get("uuid") == image["uuid"]]
        if not matches:
            matches = [candidate for candidate in remaining if candidate["architecture"] == image["architecture"]]
        if len(matches) != 1:
            unmatched.append({"architecture": image["architecture"], "uuid": image.get("uuid"), "reason": "ambiguous" if matches else "absent from uploaded IPA"})
            continue
        match = matches[0]
        remaining.remove(match)
        comparisons.append(_identity_diff(image, match))
    return {"whole_file_sha256_equal": installed.get("sha256") == uploaded.get("sha256") if installed.get("sha256") and uploaded.get("sha256") else None,
            "installed_size_bytes": installed["size_bytes"], "uploaded_size_bytes": uploaded["size_bytes"],
            "installed_sha256": installed.get("sha256"), "uploaded_sha256": uploaded.get("sha256"),
            "slices": comparisons, "unmatched_installed_slices": unmatched,
            "unmatched_uploaded_slices": [{"architecture": image["architecture"], "uuid": image.get("uuid")} for image in remaining],
            "note": "Whole-file hashes can differ when an installed universal executable has been thinned. Compare matching architecture UUIDs, slice hashes and signing metadata; these are byte comparisons, not trust verification."}


def register_installed_app_tools(mcp, api_base):
    @mcp.tool(annotations=_READ_ONLY)
    def get_installed_app_info(bundle_id: str, device_id: str | None = None, member: str | None = None, include_hashes: bool = True) -> dict:
        """Inspect installed app metadata by exact bundle ID over USB. When the device exposes AFC2, read the executable or app-relative member and return SHA-256, architecture UUIDs, CodeDirectory identifier, Team ID, slots, entitlements and CMS signer metadata. The app need not run. If AFC2 is unavailable, installation metadata remains available and access_status explains the restriction. Set include_hashes=False to read only Mach-O metadata/signature ranges."""
        return _host("info", {"bundle_id": bundle_id, "device_id": device_id, "member": member, "include_hashes": include_hashes}, timeout=180)

    @mcp.tool(annotations=_READ_ONLY)
    def get_device_file_slice(bundle_id: str, path: str | None = None, offset: int = 0, length: int = 4096, device_id: str | None = None) -> dict:
        """Read a byte range of a regular installed app-package file by app-relative path (omit path for the main executable), using USB AFC2. Offset is a file offset, not a VM address. Returns base64, range SHA-256 and next_offset; maximum 65536 bytes per call. Requires filesystem access provided by the device."""
        return _host("slice", {"bundle_id": bundle_id, "device_id": device_id, "path": path, "offset": offset, "length": length})

    @mcp.tool(annotations=_READ_ONLY)
    def compare_installed_app(bundle_id: str, ipa_id: str, device_id: str | None = None, member: str | None = None, device_member: str | None = None, timeout_seconds: int = 180) -> dict:
        """Compare an installed app with an uploaded IPA without launching it. Use member for an embedded binary from list_macho_members; optional device_member overrides its installed app-relative path. Reports exact file/slice hashes, UUIDs, CodeDirectory identifier/team/CDHash, signature slot, entitlement and signer differences. An inaccessible installed binary produces a partial result with no inferred differences."""
        deadline = time.monotonic() + max(1, min(300, timeout_seconds))
        try:
            response = requests.get(f"{api_base.rstrip('/')}/ipas/{quote(ipa_id, safe='')}/code-signature", params={"member": member, "include_hashes": True, "code_slot_limit": 0}, timeout=min(120, max(1, deadline - time.monotonic())))
            if not response.ok:
                return {"error": response.json().get("detail", f"IPA inspection returned HTTP {response.status_code}")}
            uploaded = response.json()
        except (requests.RequestException, ValueError) as exc:
            return {"error": f"Uploaded IPA inspection failed: {exc}"}
        path = device_member if device_member is not None else _relative_member(uploaded["member"]) if member is not None and not uploaded["is_main_binary"] else None
        if member is not None and not uploaded["is_main_binary"] and path is None:
            return {"error": "Specify device_member for this archive member's installed app-relative path"}
        if time.monotonic() >= deadline:
            return {"error": "Installed-app comparison timed out during uploaded IPA inspection"}
        installed = _host("info", {"bundle_id": bundle_id, "device_id": device_id, "member": path, "include_hashes": True}, timeout=max(1, deadline - time.monotonic()))
        result = {"ipa_id": ipa_id, "bundle_id": bundle_id, "uploaded_member": uploaded["member"], "installed": installed,
                  "uploaded": uploaded}
        if not installed.get("binary"):
            return {**result, "status": "partial", "comparison": None}
        return {**result, "status": "compared", "comparison": compare_binaries(installed["binary"], uploaded)}

    return compare_installed_app
