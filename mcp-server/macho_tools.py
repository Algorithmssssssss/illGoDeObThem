"""MCP tools for static Mach-O and code-signature inspection of uploaded IPAs."""

import requests

_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}


def register_macho_tools(mcp, api_base: str):
    def read(ipa_id: str, endpoint: str, **params) -> dict:
        from urllib.parse import quote
        try:
            response = requests.get(f"{api_base.rstrip('/')}/ipas/{quote(ipa_id, safe='')}/{endpoint}",
                                    params={key: value for key, value in params.items() if value is not None}, timeout=120)
            if not response.ok:
                try:
                    detail = response.json().get("detail")
                except ValueError:
                    detail = None
                return {"error": detail or f"Mach-O inspection API returned HTTP {response.status_code}"}
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            return {"error": f"Could not read Mach-O inspection API: {exc}. Confirm the updated local API is running."}

    @mcp.tool(annotations=_READ_ONLY)
    def list_macho_members(ipa_id: str, query: str = "", limit: int = 50, offset: int = 0, include_hashes: bool = False) -> dict:
        """List all Mach-O archive members, including the main executable, frameworks,
        dylibs, app extensions, and universal architecture slices. Returns member paths,
        architecture, build UUID (LC_UUID), image base and signature location. Filter by a
        case-insensitive path substring; follow next_offset to page. Set include_hashes
        to also compute whole-member and per-slice SHA-256, or use get_macho_info for one.
        Works on IPAs uploaded before this tool was added. No binary download needed.
        """
        return read(ipa_id, "machos", query=query, limit=max(1, min(200, limit)), offset=max(0, offset), include_hashes=include_hashes)

    @mcp.tool(annotations=_READ_ONLY)
    def get_macho_info(ipa_id: str, member: str | None = None) -> dict:
        """Read exact Mach-O metadata, architecture UUIDs and SHA-256 hashes of the full
        binary and every architecture slice. Specify an archive member returned by
        list_macho_members (or a path relative to the main .app); omit it for the main
        executable. UUID identifies a build, while SHA-256 identifies exact bytes.
        """
        return read(ipa_id, "macho-info", member=member)

    @mcp.tool(annotations=_READ_ONLY)
    def inspect_code_signature(ipa_id: str, member: str | None = None, architecture: str | None = None,
                               code_slot_offset: int = 0, code_slot_limit: int = 16,
                               include_hashes: bool = True, include_raw_der: bool = False) -> dict:
        """Inspect embedded signing metadata for any Mach-O in an uploaded IPA. Omit
        member for the main executable; otherwise use its archive or .app-relative path.
        All architecture slices are returned unless architecture (e.g. arm64e) is set.
        Includes primary and alternate CodeDirectories, identifier, Team ID, CDHash,
        flags, special slot hashes, paginated code slot hashes, plist and decoded DER
        entitlements, CMS certificates and identities matched to the CMS signer records.
        The output describes embedded metadata; it does not establish signature validity
        or device trust. Unsigned and partially malformed signatures are reported explicitly.
        Use include_raw_der for the original DER entitlement bytes encoded as base64.
        """
        return read(ipa_id, "code-signature", member=member, architecture=architecture,
                    code_slot_offset=max(0, code_slot_offset), code_slot_limit=max(0, min(200, code_slot_limit)),
                    include_hashes=include_hashes, include_raw_der=include_raw_der)
