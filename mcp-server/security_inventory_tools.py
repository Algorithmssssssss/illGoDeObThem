"""Masked security inventories and local restricted register export."""

import os
import tempfile
import time
from pathlib import Path
from typing import Literal
from urllib.parse import quote

import requests

from artifact_tools import api_error

Platform = Literal["ios", "android"]
_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}


def register_security_inventory_tools(mcp, api_base):
    def url(scan_id, platform, operation):
        collection = "ipas" if platform == "ios" else "apks"
        return f"{api_base.rstrip('/')}/{collection}/{quote(scan_id, safe='')}/{operation}"

    def get(scan_id, platform, operation, params):
        try:
            response = requests.get(url(scan_id, platform, operation), params=params, timeout=120)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            return api_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    def scan_secrets(scan_id: str, platform: Platform, path_glob: str | None = None,
                     include_identifiers: bool = True, include_entropy: bool = True,
                     classification: str | None = None, offset: int = 0, limit: int = 100) -> dict:
        """Inventory potential credentials, cloud API keys, private/public keys,
        identifiers, tokens, keystores and opaque blobs across a mobile archive.
        Findings are masked and deduplicated with source locations and confidence.
        Use classification and next_offset to page. No raw secret values are returned."""
        return get(scan_id, platform, "scan-secrets", {
            "path_glob": path_glob, "include_identifiers": include_identifiers,
            "include_entropy": include_entropy, "classification": classification,
            "offset": offset, "limit": limit,
        })

    @mcp.tool(annotations=_READ_ONLY)
    def inventory_endpoints(scan_id: str, platform: Platform, query: str = "",
                            path_glob: str | None = None, offset: int = 0, limit: int = 100) -> dict:
        """Inventory deduplicated HTTP(S) endpoints, candidate hostnames and
        relative API routes with source offsets. URL credentials and query
        values are excluded. Filter by host or route and follow next_offset."""
        return get(scan_id, platform, "inventory-endpoints", {
            "query": query, "path_glob": path_glob, "offset": offset, "limit": limit,
        })

    def pins(scan_id, platform, deadline):
        while time.monotonic() < deadline:
            try:
                response = requests.post(url(scan_id, platform, "inventory-tls-pins"),
                                         timeout=min(30, max(1, deadline - time.monotonic())))
                response.raise_for_status()
                data = response.json()
            except (requests.RequestException, ValueError) as exc:
                return api_error(exc)
            if data.get("status") == "done":
                return data["result"]
            time.sleep(1)
        return {"error": "TLS pin configuration analysis is still running; repeat the tool."}

    @mcp.tool(annotations=_READ_ONLY)
    def inventory_tls_pins(scan_id: str, platform: Platform, peer_scan_id: str | None = None,
                           timeout_seconds: int = 120) -> dict:
        """Read iOS ATS NSPinnedDomains or Android's declared network security
        XML including inherited pin sets and expiration dates. Optionally supply
        the opposite-platform scan ID to compare configured pinned domains.
        Programmatic pinning is outside this static configuration inventory."""
        deadline = time.monotonic() + max(1, min(timeout_seconds, 300))
        result = pins(scan_id, platform, deadline)
        if not peer_scan_id or "error" in result:
            return result
        peer = pins(peer_scan_id, "android" if platform == "ios" else "ios", deadline)
        if "error" in peer:
            return {"inventory": result, "peer_error": peer}
        ios, android = (result, peer) if platform == "ios" else (peer, result)

        def missing(left, right):
            return sorted({row["domain"] for row in left["domains"] if row["pins"] and not any(
                other["pins"] and (row["domain"] == other["domain"] or
                (other["include_subdomains"] and row["domain"].endswith("." + other["domain"])))
                for other in right["domains"])})

        return {"ios": ios, "android": android, "missing_on_android": missing(ios, android),
                "missing_on_ios": missing(android, ios),
                "coverage": "declared static pinning configuration"}

    def export(scan_id, platform, dest_path, format, path_glob, include_identifiers, include_entropy):
        temporary = None
        try:
            dest = Path(dest_path).expanduser().absolute()
            if dest.exists():
                return {"error": "Destination already exists"}
            params = {"format": format, "path_glob": path_glob, "include_identifiers": include_identifiers,
                      "include_entropy": include_entropy}
            with requests.post(url(scan_id, platform, "export-secret-register"), params=params,
                               stream=True, timeout=(10, 120)) as response:
                if response.status_code != 200:
                    return {"error": "Restricted export failed", "status_code": response.status_code}
                if response.headers.get("X-Restricted-Register") != "true":
                    return {"error": "Unexpected export response"}
                with tempfile.NamedTemporaryFile(dir=dest.parent, prefix=".secret-register-", delete=False) as output:
                    temporary = Path(output.name)
                    os.fchmod(output.fileno(), 0o600)
                    size = 0
                    for chunk in response.iter_content(256 * 1024):
                        output.write(chunk)
                        size += len(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                expected = response.headers.get("Content-Length")
                if expected is not None and int(expected) != size:
                    return {"error": "Incomplete restricted export"}
                os.link(temporary, dest)
                return {"path": str(dest), "size_bytes": size, "restricted": True,
                        "finding_count": int(response.headers.get("X-Finding-Count", 0)),
                        "inventory_incomplete": response.headers.get("X-Inventory-Incomplete") == "true"}
        except (requests.RequestException, OSError, ValueError):
            return {"error": "Restricted register could not be saved"}
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": False})
    def export_secret_register(scan_id: str, platform: Platform, dest_path: str,
                               path_glob: str | None = None, include_identifiers: bool = True,
                               include_entropy: bool = True) -> dict:
        """Explicitly save a restricted JSON register containing full candidate
        values to a new local file with mode 0600. Provide a destination path.
        The tool returns file metadata only. No existing file is overwritten."""
        return export(scan_id, platform, dest_path, "json", path_glob, include_identifiers, include_entropy)

    @mcp.tool(annotations={"readOnlyHint": False, "destructiveHint": False})
    def export_revocation_csv(scan_id: str, platform: Platform, dest_path: str,
                              path_glob: str | None = None, include_entropy: bool = False) -> dict:
        """Explicitly save a restricted CSV of credential/revocation candidates
        to a new local file with mode 0600. The tool returns metadata only.
        Formula-looking cells are quoted; exact values are in the JSON register."""
        return export(scan_id, platform, dest_path, "csv", path_glob, False, include_entropy)
