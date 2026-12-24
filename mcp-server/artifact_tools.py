"""Cross-platform archive metadata, manifest and verified file exports."""

import hashlib
import os
import tempfile
from pathlib import Path
from typing import Literal
from urllib.parse import quote, unquote

import requests

Platform = Literal["ios", "android"]
_READ_ONLY = {"readOnlyHint": True, "destructiveHint": False}


def api_error(exc, fallback="Could not read the analysis API") -> dict:
    response = getattr(exc, "response", None)
    if response is None and exc.args and isinstance(exc.args[0], requests.Response):
        response = exc.args[0]
    if response is None:
        return {"error": fallback, "detail": str(exc), "hint": "Check API connectivity and try again."}
    try:
        body = response.json()
        detail = body.get("detail", body) if isinstance(body, dict) else body
    except ValueError:
        detail = None
    return {"error": detail or fallback, "status_code": response.status_code,
            "detail": detail, "hint": "Check the scan ID, request parameters and API version."}


def register_artifact_tools(mcp, api_base):
    def endpoint(scan_id, platform):
        collection = "ipas" if platform == "ios" else "apks"
        return f"{api_base.rstrip('/')}/{collection}/{quote(scan_id, safe='')}"

    def get_json(url, **params):
        try:
            response = requests.get(url, params=params, timeout=120)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            return api_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    def get_artifact_metadata(scan_id: str, platform: Platform) -> dict:
        """Read original archive size, SHA-256, filename, upload time, status, and
        app identity/version metadata for an uploaded IPA, APK or AAB."""
        return get_json(endpoint(scan_id, platform))

    @mcp.tool(annotations=_READ_ONLY)
    def get_artifact_hashes(scan_id: str, platform: Platform) -> dict:
        """Return the original upload's SHA-256, size, filename and upload timestamp."""
        info = get_json(endpoint(scan_id, platform))
        if "error" in info:
            return info
        return {key: info.get(key) for key in ("sha256", "size_bytes", "original_filename", "uploaded_at")}

    @mcp.tool(annotations=_READ_ONLY)
    def get_archive_manifest(scan_id: str, platform: Platform, cursor: int = 0,
                             limit: int = 200, path: str | None = None, glob: str | None = None,
                             include_hashes: bool = False) -> dict:
        """List actual ZIP entries, without synthetic parent directories. Follow
        next_cursor until null using the same filters. path is an archive-relative
        directory, glob matches full archive paths, and entry_index identifies
        duplicate ZIP names. Optional SHA-256 calculation reads the returned members."""
        return get_json(endpoint(scan_id, platform) + "/archive-manifest", cursor=cursor,
                        limit=limit, path=path, glob=glob, include_hashes=include_hashes)

    def save_download(url, dest_path, params=None, byte_range=None, require_digest=False):
        temporary = None
        try:
            headers = {"Range": byte_range} if byte_range else {}
            with requests.get(url, params=params, headers=headers, stream=True, timeout=(10, 120)) as response:
                response.raise_for_status()
                if byte_range and response.status_code != 206:
                    return {"error": "The API did not honor the requested byte range."}
                if not byte_range and response.status_code != 200:
                    return {"error": "Expected a complete download."}
                expected = response.headers.get("X-Content-SHA256")
                if require_digest and not expected:
                    return {"error": "The API did not supply an archive SHA-256. Check the API version."}
                if dest_path:
                    dest = Path(dest_path).expanduser().absolute()
                else:
                    filename = response.headers.get("Content-Disposition", "").split("filename*=UTF-8''")[-1]
                    name = Path(unquote(filename)).name if filename else "artifact.bin"
                    if name in ("", ".", ".."):
                        name = "artifact.bin"
                    dest = Path(tempfile.mkdtemp(prefix="illgodeobthem-")) / name
                if dest.exists():
                    return {"error": f"Destination already exists: {dest}"}
                digest = hashlib.sha256()
                size = 0
                with tempfile.NamedTemporaryFile(dir=dest.parent, prefix=".artifact-", delete=False) as output:
                    temporary = Path(output.name)
                    for chunk in response.iter_content(256 * 1024):
                        if chunk:
                            output.write(chunk)
                            digest.update(chunk)
                            size += len(chunk)
                actual = digest.hexdigest()
                length = response.headers.get("Content-Length")
                if length is not None and size != int(length):
                    return {"error": "Download length did not match the API response."}
                if expected and not byte_range and actual != expected.lower():
                    return {"error": "Downloaded bytes did not match the archive SHA-256."}
                os.link(temporary, dest)  # atomic publication without overwriting existing files
                return {"path": str(dest), "size_bytes": size, "sha256": actual,
                        "verified": bool(expected and not byte_range),
                        "content_range": response.headers.get("Content-Range")}
        except requests.RequestException as exc:
            return api_error(exc)
        except (OSError, ValueError) as exc:
            return {"error": str(exc)}
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    @mcp.tool()
    def download_artifact(scan_id: str, platform: Platform, dest_path: str | None = None) -> dict:
        """Download the entire original upload to the MCP host and verify SHA-256.
        Provide an unused local destination path, or omit it for a temporary
        directory. Existing files are never overwritten. Returns the actual local path."""
        return save_download(endpoint(scan_id, platform) + "/download", dest_path, require_digest=True)

    @mcp.tool()
    def download_archive_member(scan_id: str, platform: Platform, path: str,
                                dest_path: str | None = None, offset: int | None = None,
                                length: int | None = None) -> dict:
        """Download an archive-relative file to the MCP host. Optionally supply
        a member-relative byte offset and length. Without a length, download to
        the end of the member. Returns SHA-256 of the downloaded bytes."""
        if (offset is not None and offset < 0) or (length is not None and length <= 0):
            return {"error": "offset must be non-negative and length must be positive"}
        byte_range = None
        if offset is not None or length is not None:
            start = offset or 0
            end = str(start + length - 1) if length is not None else ""
            byte_range = f"bytes={start}-{end}"
        return save_download(endpoint(scan_id, platform) + "/file/download", dest_path,
                             params={"path": path}, byte_range=byte_range)

    def post_json(url, body):
        try:
            response = requests.post(url, json=body, timeout=120)
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            return api_error(exc)

    @mcp.tool(annotations=_READ_ONLY)
    def search_artifact(scan_id: str, platform: Platform, query_regex: str,
                        case_sensitive: bool = False, literal: bool = False,
                        path_glob: str | None = None, include_binary: bool = True,
                        max_hits: int = 50, context_bytes: int = 48,
                        decode: list[Literal["utf8", "utf16le", "base64"]] | None = None,
                        cursor: int = 0, member_cursor: int = 0) -> dict:
        """Search an uploaded IPA/APK/AAB for a regex or literal with file offsets,
        file-backed native virtual addresses, escaped context, and deduplicated
        locations. Recognized secret-like values are masked by the API. Defaults
        to UTF-8 bytes and UTF-16LE text/ASCII-compatible embedded strings; base64 decoding is opt-in.
        Follow next_cursor for result pages with the same member_cursor and
        next_member_cursor for remaining members. Inspect coverage for skipped or
        incomplete members. Use path_glob to narrow very large searches."""
        body = dict(query_regex=query_regex, case_sensitive=case_sensitive, literal=literal,
                    path_glob=path_glob, include_binary=include_binary, max_hits=max_hits,
                    context_bytes=context_bytes, cursor=cursor, member_cursor=member_cursor)
        if decode is not None:
            body["decode"] = decode
        return post_json(endpoint(scan_id, platform) + "/search", body)

    @mcp.tool(annotations=_READ_ONLY)
    def search_strings(scan_id: str, platform: Platform,
                       category: Literal["all", "url", "host", "cloud_key", "pem", "jwt", "storage_key", "high_entropy"] = "all",
                       query: str | None = None, path_glob: str | None = None,
                       min_length: int = 4, max_hits: int = 50,
                       cursor: int = 0, member_cursor: int = 0,
                       decode: list[Literal["utf8", "utf16le", "base64"]] | None = None) -> dict:
        """Extract printable strings or preset categories from an app archive.
        Filter by a literal substring or member glob. Results include masked
        evidence, grouped locations and pagination/coverage metadata."""
        body = dict(category=category, query=query, path_glob=path_glob, min_length=min_length,
                    max_hits=max_hits, cursor=cursor, member_cursor=member_cursor)
        if decode is not None:
            body["decode"] = decode
        return post_json(endpoint(scan_id, platform) + "/search-strings", body)

    @mcp.tool(annotations=_READ_ONLY)
    def find_high_entropy_blobs(scan_id: str, platform: Platform, path_glob: str | None = None,
                                min_length: int = 64, min_entropy: float = 3.5,
                                encoding: Literal["any", "base64", "hex"] = "any",
                                max_hits: int = 50, cursor: int = 0, member_cursor: int = 0) -> dict:
        """Find high-entropy base64-like or hexadecimal candidates, including
        large opaque literals. Returns their length, Shannon entropy, file
        offsets and deduplicated locations. Candidate content is redacted."""
        return post_json(endpoint(scan_id, platform) + "/entropy",
                         dict(path_glob=path_glob, min_length=min_length, min_entropy=min_entropy,
                              encoding=encoding, max_hits=max_hits, cursor=cursor, member_cursor=member_cursor))

    @mcp.tool(annotations=_READ_ONLY)
    def read_binary_slice(scan_id: str, platform: Platform, path: str,
                          offset: int = 0, length: int = 256) -> dict:
        """Read exact raw bytes of an archive member as hex (maximum 64 KiB).
        Offsets are member-relative. Includes slice SHA-256 and native file-backed
        segment mappings when available. Use only when raw byte evidence is needed."""
        return get_json(endpoint(scan_id, platform) + "/binary-slice",
                        path=path, offset=offset, length=length)


    @mcp.tool(annotations=_READ_ONLY)
    def get_scan_artifact_summary(scan_id: str, platform: Platform) -> dict:
        """Summarize physical archive entries, file sizes, extensions, Android ABIs,
        iOS frameworks, shipped debug artifacts and potential protected containers.
        Counts are based on ZIP metadata and filenames."""
        return get_json(endpoint(scan_id, platform) + "/artifact-summary")
