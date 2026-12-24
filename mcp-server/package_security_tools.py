"""Android and iOS static package security MCP tools."""

import time
from typing import Literal
from urllib.parse import quote

import requests

from artifact_tools import api_error

_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}


def register_package_security_tools(mcp, api_base):
    def endpoint(collection, scan_id, operation):
        return f"{api_base.rstrip('/')}/{collection}/{quote(scan_id, safe='')}/{operation}"

    def android(apk_id, operation, params, timeout_seconds, retry):
        deadline = time.monotonic() + max(1, timeout_seconds)
        job_id = None
        while time.monotonic() < deadline:
            try:
                response = requests.post(endpoint("apks", apk_id, operation),
                                         params={**params, "retry": retry},
                                         timeout=min(30, max(1, deadline - time.monotonic())))
                response.raise_for_status()
                data = response.json()
            except (requests.RequestException, ValueError) as exc:
                return api_error(exc)
            if data.get("status") == "done":
                return data["result"]
            job_id = data.get("job_id")
            retry = False
            time.sleep(1)
        return {"error": "Package analysis is still running; repeat the tool to retrieve its result.", "job_id": job_id}

    def ios(ipa_id, operation, params=None, body=None):
        try:
            url = endpoint("ipas", ipa_id, operation)
            response = requests.get(url, params=params, timeout=60) if body is None else requests.post(url, json=body, timeout=60)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            return api_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    def get_android_manifest_xml(apk_id: str, module: str = "base", timeout_seconds: int = 120,
                                 retry: bool = False) -> dict:
        """Decode the complete Android manifest, including application flags,
        SDK versions, component exported/permission attributes, intent filters,
        metadata and resource references. Supports APKs and AAB module manifests.
        Security-sensitive credential values are masked."""
        return android(apk_id, "manifest-xml", {"module": module}, timeout_seconds, retry)

    @mcp.tool(annotations=_READ_ONLY)
    def get_android_resources(apk_id: str, query: str = "", type: str | None = None,
                              offset: int = 0, limit: int = 50, timeout_seconds: int = 120,
                              retry: bool = False) -> dict:
        """Search compiled Android resource entries by name, resource ID, type,
        value or archive path. Includes resolved APK configurations and values.
        Follow next_offset to page. Use type='xml' for network security or backup
        configuration; the resource path is usable with read_android_resource_xml."""
        return android(apk_id, "resources", {"query": query, "type": type, "offset": max(0, offset),
                                             "limit": max(1, min(200, limit))}, timeout_seconds, retry)

    @mcp.tool(annotations=_READ_ONLY)
    def read_android_resource_xml(apk_id: str, path: str, timeout_seconds: int = 120,
                                  retry: bool = False) -> dict:
        """Decode a compiled Android XML member at its exact archive-relative
        path, including obfuscated res filenames and AAB protobuf XML. Returns
        XML and a structured tree; recognized credentials are masked."""
        return android(apk_id, "resource-xml", {"path": path}, timeout_seconds, retry)

    @mcp.tool(annotations=_READ_ONLY)
    def verify_android_signature(apk_id: str, timeout_seconds: int = 120, retry: bool = False) -> dict:
        """Use the Android apksigner verifier on the original uploaded APK.
        Returns overall cryptographic verification, per-scheme results, signer
        certificate and public-key SHA-256 fingerprints, SDK range and warnings.
        APK schemes do not apply to the original AAB; a detached v4 signature
        is not supplied by an APK alone."""
        return android(apk_id, "verify-signature", {}, timeout_seconds, retry)

    @mcp.tool(annotations=_READ_ONLY)
    def get_provisioning_profile(ipa_id: str, path: str | None = None) -> dict:
        """Decode and verify the embedded provisioning-profile CMS signature.
        Returns application/team identity, expiration, platform and entitlement
        fields. Omit path for the main application profile. Certificate trust
        chain verification is separate from the CMS content signature."""
        return ios(ipa_id, "provisioning-profile", {"path": path})

    @mcp.tool(annotations=_READ_ONLY)
    def get_ios_package_security(ipa_id: str) -> dict:
        """Inspect the main Info.plist, App Transport Security configuration,
        normalized Firebase plist fields, and decoded DartDefines when present."""
        return ios(ipa_id, "package-security")

    @mcp.tool(annotations=_READ_ONLY)
    def search_plists(ipa_id: str, keys: list[str] | None = None, path_glob: str | None = None,
                      offset: int = 0, limit: int = 50) -> dict:
        """Search all shipped XML and binary plists by key name or dotted key
        path, including nested keys. With no keys, list top-level values.
        Credential-like fields are masked. Follow next_offset for more results."""
        return ios(ipa_id, "search-plists", body={"keys": keys, "path_glob": path_glob,
                                                 "offset": max(0, offset), "limit": max(1, min(200, limit))})

    @mcp.tool(annotations=_READ_ONLY)
    def decode_plist_value(ipa_id: str, path: str, key: str,
                           encoding: Literal["auto", "base64", "dart_defines"] = "auto") -> dict:
        """Decode an exact plist key, dotted path or JSON pointer. DartDefines
        are decoded into key/value entries; use encoding='base64' for other
        encoded values. Credential-like fields are masked."""
        return ios(ipa_id, "decode-plist-value", {"path": path, "key": key, "encoding": encoding})

    return get_android_manifest_xml, verify_android_signature
