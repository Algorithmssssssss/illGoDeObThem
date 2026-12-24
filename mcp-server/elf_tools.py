"""MCP tools for architecture-aware Android ELF library analysis."""

from typing import Literal
from urllib.parse import quote

import requests

from artifact_tools import api_error

_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}


def register_elf_tools(mcp, api_base):
    def request(apk_id, operation, params=None, body=None):
        url = f"{api_base.rstrip('/')}/apks/{quote(apk_id, safe='')}/{operation}"
        try:
            response = requests.get(url, params=params, timeout=120) if body is None else requests.post(url, json=body, timeout=120)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            return api_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    def list_elf_members(apk_id: str, query: str = "", abi: str | None = None,
                         architecture: str | None = None, offset: int = 0, limit: int = 100,
                         include_hashes: bool = False) -> dict:
        """Discover real ELF binaries in an APK or AAB by magic and header,
        including libraries in assets and module paths. Filter by ABI or
        architecture and follow next_offset. Enable hashes for the page."""
        return request(apk_id, "elf-members", {"query": query, "abi": abi, "architecture": architecture,
                       "offset": offset, "limit": limit, "include_hashes": include_hashes})

    @mcp.tool(annotations=_READ_ONLY)
    def get_elf_info(apk_id: str, member: str, abi: str | None = None) -> dict:
        """Inspect one ELF member's architecture, build ID, SHA-256, entry and
        image base, sections, segments, imported/exported names, dependencies,
        stripping status and static hardening indicators. Use a full archive
        path or unique basename with an optional ABI."""
        return request(apk_id, "elf-info", {"member": member, "abi": abi})

    @mcp.tool(annotations=_READ_ONLY)
    def list_native_functions(apk_id: str, member: str, abi: str | None = None, query: str = "",
                              kind: Literal["defined", "imports", "exports", "all"] = "defined",
                              include_unwind: bool = True, offset: int = 0, limit: int = 100) -> dict:
        """List native ELF functions from symbol tables and unwind records.
        Stripped function starts have synthetic names with explicit source and
        size confidence. Imports have no defined address. Query by name,
        alias or virtual address and follow next_offset."""
        return request(apk_id, "native-functions", {"member": member, "abi": abi, "query": query, "kind": kind,
                       "include_unwind": include_unwind, "offset": offset, "limit": limit})

    @mcp.tool(annotations=_READ_ONLY)
    def disassemble_native(apk_id: str, member: str, address: int | str | None = None, name: str | None = None,
                           abi: str | None = None, count: int = 32,
                           address_kind: Literal["virtual", "file_offset", "image_offset", "runtime"] = "virtual",
                           runtime_base: int | str | None = None,
                           mode: Literal["auto", "arm", "thumb"] = "auto") -> dict:
        """Disassemble file-backed executable code using the ELF architecture.
        Use an exact virtual address or unique function name. File offsets,
        image offsets and runtime addresses with the image load base are
        supported. ARM/Thumb mode is detected from symbols when available
        or can be selected explicitly. Returns instruction bytes and offsets."""
        return request(apk_id, "disassemble-native", body={"member": member, "abi": abi, "address": address,
                       "name": name, "count": count, "address_kind": address_kind, "runtime_base": runtime_base, "mode": mode})

    @mcp.tool(annotations=_READ_ONLY)
    def get_elf_strings(apk_id: str, member: str, abi: str | None = None, query: str = "",
                        min_length: int = 4, encoding: Literal["all", "ascii", "utf16le", "utf16be"] = "all",
                        section: str | None = None, scope: Literal["all", "loaded"] = "all",
                        offset: int = 0, limit: int = 100) -> dict:
        """Search printable ASCII and ASCII-compatible UTF-16 strings in one ELF binary.
        Results have exact member-relative offsets, mapped virtual addresses
        where available, and a section name. Recognized credentials are masked.
        Restrict to a section or loaded ranges and follow next_offset."""
        return request(apk_id, "elf-strings", {"member": member, "abi": abi, "query": query, "min_length": min_length,
                       "encoding": encoding, "section": section, "scope": scope, "offset": offset, "limit": limit})
