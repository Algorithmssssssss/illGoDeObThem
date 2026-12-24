"""MCP access to shipped debug artifacts and build-matched symbolication."""

from typing import Literal
from urllib.parse import quote

import requests

from artifact_tools import api_error

Platform = Literal["ios", "android"]
_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}


def register_debug_symbol_tools(mcp, api_base):
    def url(scan_id, platform, operation):
        collection = "ipas" if platform == "ios" else "apks"
        return f"{api_base.rstrip('/')}/{collection}/{quote(scan_id, safe='')}/{operation}"

    def request(scan_id, platform, operation, params=None, body=None):
        try:
            endpoint = url(scan_id, platform, operation)
            response = requests.get(endpoint, params=params, timeout=120) if body is None else requests.post(endpoint, json=body, timeout=120)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            return api_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    def list_symbol_files(scan_id: str, platform: Platform = "ios", query: str = "",
                          include_embedded: bool = True, offset: int = 0, limit: int = 100) -> dict:
        """Inventory shipped Apple .symbols, dSYM/DWARF, ELF debug files,
        BCSymbolMaps and linker maps. Includes sizes and embedded build UUIDs
        or ELF build IDs when available. Follow next_offset for more files."""
        return request(scan_id, platform, "symbol-files",
                       {"query": query, "include_embedded": include_embedded, "offset": max(0, offset),
                        "limit": max(1, min(300, limit))})

    @mcp.tool(annotations=_READ_ONLY)
    def parse_symbols(scan_id: str, path: str, platform: Platform = "ios",
                      query: str = "", architecture: str | None = None, slice_offset: int | None = None,
                      offset: int = 0, limit: int = 200) -> dict:
        """Parse one debug artifact from the archive. Returns source paths,
        project/third-party/SDK groups, developer/archive paths, code symbol
        names, class candidates and security-related symbols with addresses
        where verified. Filter by name/path or hex address and page with next_offset."""
        return request(scan_id, platform, "parse-symbols",
                       {"path": path, "query": query, "architecture": architecture, "slice_offset": slice_offset,
                        "offset": max(0, offset), "limit": max(1, min(500, limit))})

    @mcp.tool(annotations=_READ_ONLY)
    def summarize_debug_exposure(scan_id: str, platform: Platform = "ios",
                                  include_embedded: bool = True) -> dict:
        """Summarize debug artifact sizes, exposed source paths, project/SDK/
        third-party counts, developer build locations and security-related
        symbol names. Includes per-file results and explicit coverage limits."""
        return request(scan_id, platform, "debug-exposure", {"include_embedded": include_embedded})

    @mcp.tool(annotations=_READ_ONLY)
    def symbolicate(scan_id: str, addresses: list[int | str], platform: Platform = "ios",
                    member: str | None = None, architecture: str | None = None, slice_offset: int | None = None,
                    symbol_path: str | None = None, build_uuid: str | None = None, build_id: str | None = None,
                    address_kind: Literal["virtual", "image_offset", "runtime"] = "virtual",
                    runtime_base: int | str | None = None) -> dict:
        """Resolve up to 100 addresses to names and source lines. Uses exact
        Mach-O UUID/architecture or ELF build ID/debuglink matching for external
        debug artifacts. Virtual addresses are unslid; use image_offset for
        image-relative PCs or runtime with the image's load address. Omit member
        for the main iOS binary; Android usually requires an exact library path.
        Selecting a standalone debug artifact without a matching binary is
        explicitly identified as symbol-file-only."""
        return request(scan_id, platform, "symbolicate", body={
            "addresses": addresses, "member": member, "architecture": architecture, "slice_offset": slice_offset,
            "symbol_path": symbol_path, "build_uuid": build_uuid, "build_id": build_id,
            "address_kind": address_kind, "runtime_base": runtime_base,
        })

    return symbolicate
