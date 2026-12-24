"""Mobile scan discovery, protection fingerprinting and masked comparison."""

import time
from typing import Literal

import requests

from artifact_tools import api_error

Platform = Literal["ios", "android"]
Section = Literal["endpoints", "secrets", "symbols", "tls_pins", "plist_keys", "signing"]
_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}


def register_mobile_workflow_tools(mcp, api_base):
    endpoint = f"{api_base.rstrip('/')}/mobile"

    def post(operation, body, timeout_seconds=300):
        deadline = time.monotonic() + max(1, min(timeout_seconds, 600))
        data = {}
        while time.monotonic() < deadline:
            try:
                response = requests.post(f"{endpoint}/{operation}", json=body,
                                         timeout=max(1, deadline - time.monotonic()))
                response.raise_for_status()
                data = response.json()
            except (requests.RequestException, ValueError) as exc:
                return api_error(exc)
            if data.get("status") == "done":
                return data["result"]
            if data.get("status") != "pending":
                return data
            time.sleep(1)
        return {"error": "Mobile analysis is still running; repeat the tool.", "jobs": data.get("jobs", [])}

    @mcp.tool(annotations=_READ_ONLY)
    def list_mobile_scans(platform: Platform | None = None, app_name: str | None = None,
                          bundle_or_package: str | None = None, version: str | None = None,
                          since: str | None = None, status: str | None = None,
                          offset: int = 0, limit: int = 100) -> dict:
        """List both iOS and Android uploads, newest first, with app identity,
        version, archive hash and lightweight protection hints. Filter by
        app name, bundle/package, exact version, ISO timestamp or scan status.
        Follow next_offset for stable paging."""
        try:
            response = requests.get(f"{endpoint}/scans", params={
                "platform": platform, "app_name": app_name, "bundle_or_package": bundle_or_package,
                "version": version, "since": since, "status": status, "offset": offset, "limit": limit,
            }, timeout=120)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            return api_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    def find_latest_app_pair(app_name: str | None = None, version: str | None = None,
                             bundle_or_package: str | None = None, platforms: list[Platform] | None = None,
                             ios_bundle_id: str | None = None, android_package: str | None = None,
                             since: str | None = None, status: str = "ready") -> dict:
        """Find the newest complete set of scans sharing a normalized app name
        or bundle/package and the exact version. Defaults to ready iOS and
        Android scans. Explicit per-platform IDs can pair differently named
        apps. Returns matched=false and latest candidates if no pair exists."""
        return post("find-latest-app-pair", {"app_name": app_name, "version": version,
                    "bundle_or_package": bundle_or_package, "platforms": platforms if platforms is not None else ["ios", "android"],
                    "ios_bundle_id": ios_bundle_id, "android_package": android_package,
                    "since": since, "status": status}, timeout_seconds=120)

    @mcp.tool(annotations=_READ_ONLY)
    def get_protection_profile(scan_id: str, platform: Platform | None = None,
                               timeout_seconds: int = 120) -> dict:
        """Fingerprint observed Projprt and ToolChecker artifacts, Flutter AOT
        versions and snapshot symbol variants, shipped debug symbols, Android
        resource-name obfuscation candidates and debuggable flag, or iOS
        FairPlay encryption commands and get-task-allow entitlement."""
        return post("protection-profile", {"scan_id": scan_id, "platform": platform}, timeout_seconds)

    @mcp.tool(annotations=_READ_ONLY)
    def compare_scans(a: str, b: str, platform_a: Platform | None = None, platform_b: Platform | None = None,
                      sections: list[Section] | None = None, limit: int = 100,
                      path_glob_a: str | None = None, path_glob_b: str | None = None,
                      include_entropy: bool = False, timeout_seconds: int = 360) -> dict:
        """Compare two existing scan IDs, even across platforms. Direction is
        a to b. Reports added/removed URL, host, relative route, masked secret,
        symbol, TLS pin and plist key inventories plus signing metadata.
        Select sections to focus the diff. Path globs scope endpoint and
        credential scans. Coverage and truncation are reported for each section."""
        return post("compare-scans", {
            "a": a, "b": b, "platform_a": platform_a, "platform_b": platform_b,
            "sections": sections if sections is not None else ["endpoints", "secrets", "symbols", "tls_pins", "plist_keys", "signing"],
            "limit": limit, "path_glob_a": path_glob_a, "path_glob_b": path_glob_b, "include_entropy": include_entropy,
        }, timeout_seconds)
