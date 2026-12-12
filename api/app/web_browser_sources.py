"""Validate and archive static files copied from Chrome's debugger."""

import base64
import binascii
import json
import re
from io import BytesIO
from time import monotonic
from typing import Literal
from urllib.parse import unquote, urljoin, urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

from pydantic import BaseModel, Field

from .web_capture import _fetch, normalize_url

SOURCE_LIMIT = 8 * 1024 * 1024
TOTAL_LIMIT = 28 * 1024 * 1024
MAX_FILES = 220
MAX_WIRE_BYTES = 36 * 1024 * 1024
_INLINE_MAP = re.compile(r"sourceMappingURL\s*=\s*data:application/json[^,\s]*;base64,([A-Za-z0-9+/=]+)")
_MAP_URL = re.compile(r"(?://[#@]|/\*#)\s*sourceMappingURL\s*=\s*([^\s*]+)")
_MIME = re.compile(r"[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*")


class BrowserFile(BaseModel):
    url: str = Field(max_length=4096)
    kind: Literal["page", "script", "style", "asset", "map"]
    content_type: str = Field(max_length=120)
    body: str = Field(max_length=4 * ((SOURCE_LIMIT + 2) // 3))
    base64: bool = False


class BrowserSnapshot(BaseModel):
    files: list[BrowserFile] = Field(max_length=180)
    truncated: bool = False
    skipped: int = Field(default=0, ge=0, le=100000)


def _origin(url):
    return url.scheme, url.hostname, url.port or (443 if url.scheme == "https" else 80)


def _browser_file(item: BrowserFile, start_url: str):
    url = urlsplit(item.url)
    if (url.scheme not in {"http", "https"} or not url.hostname
            or url.username is not None or url.password is not None or url.query or url.fragment):
        raise ValueError("Invalid source URL")
    if item.kind == "page" and _origin(url) != _origin(urlsplit(start_url)):
        raise ValueError("Cross-origin document")
    mime = item.content_type.lower()
    if not _MIME.fullmatch(mime):
        mime = "application/octet-stream"
    if item.kind == "asset" and not (
        mime.startswith(("image/", "font/", "audio/", "video/"))
        or mime in {"application/octet-stream", "application/font-woff", "application/wasm",
                    "application/x-font-ttf", "application/x-font-opentype", "application/x-font-woff",
                    "application/manifest+json", "application/json", "application/vnd.ms-fontobject"}
    ):
        raise ValueError("Unexpected static resource type")
    raw = base64.b64decode(item.body, validate=True) if item.base64 else item.body.encode()
    if len(raw) > SOURCE_LIMIT:
        raise ValueError("Source file too large")
    row = {"url": item.url, "kind": item.kind, "content_type": mime, "size": len(raw), "browser": True}
    textual = item.kind != "asset" or mime in {"image/svg+xml", "application/manifest+json", "application/json"}
    if textual:
        row["source"] = raw.decode("utf-8", errors="replace")
    else:
        row["data_base64"] = base64.b64encode(raw).decode("ascii")
    return row


def _mapped_files(file):
    if file["kind"] == "map":
        raw = file["source"]
    elif file["kind"] == "script":
        match = _INLINE_MAP.search(file["source"])
        if not match:
            return
        raw = base64.b64decode(match[1], validate=True)
    else:
        return
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("version") != 3:
        return
    names, contents = data.get("sources"), data.get("sourcesContent")
    if not isinstance(names, list) or not isinstance(contents, list):
        return
    for index, (name, content) in enumerate(zip(names, contents)):
        if index >= MAX_FILES:
            break
        if not isinstance(name, str) or not isinstance(content, str) or not name or not content:
            continue
        name = re.split(r"[?#]", name[:1000], 1)[0]
        yield {"url": file["url"] + "#mapped-" + str(index), "name": name, "kind": "mapped",
               "browser": True, "content_type": "text/plain", "size": len(content.encode()), "source": content}


def _referenced_maps(start_url: str, files: list[dict], saved_urls: dict, budget: int):
    deadline = monotonic() + 8
    origin = _origin(urlsplit(start_url))
    tried = set()
    for file in files:
        if len(tried) >= 8 or monotonic() >= deadline or budget <= 0:
            break
        if file["kind"] not in {"script", "style"}:
            continue
        match = _MAP_URL.search(file["source"])
        if not match or match[1].startswith("data:"):
            continue
        try:
            url = normalize_url(urljoin(file["url"], match[1]))
            parsed = urlsplit(url)
            if (_origin(parsed) != origin or parsed.query or not parsed.path.lower().endswith(".map")
                    or url in saved_urls or url in tried):
                continue
            tried.add(url)
            redirect, source = _fetch(url, "map", deadline, budget)
            if redirect or not source:
                continue
            metadata = json.loads(source["source"])
            if not isinstance(metadata, dict) or metadata.get("version") != 3:
                continue
        except (ValueError, OSError, RecursionError):
            continue
        source["browser"] = True
        budget -= source["size"]
        yield source


def merge_snapshot(start_url: str, saved: list[dict], snapshot: BrowserSnapshot):
    # Preserve stable saved-file IDs for endpoint and environment evidence.
    index = {file["url"]: number for number, file in enumerate(saved)}
    total = sum(file["size"] for file in saved)
    accepted = []
    skipped = snapshot.skipped
    limited = snapshot.truncated

    def save(file):
        nonlocal total, limited
        pos = index.get(file["url"])
        old_size = saved[pos]["size"] if pos is not None else 0
        next_total = total - old_size + file["size"]
        if next_total > TOTAL_LIMIT or (pos is None and len(saved) >= MAX_FILES):
            limited = True
            return False
        if pos is None:
            index[file["url"]] = len(saved)
            saved.append(file)
        else:
            saved[pos] = file
        total = next_total
        return True

    for item in snapshot.files:
        try:
            file = _browser_file(item, start_url)
        except (ValueError, binascii.Error):
            skipped += 1
            continue
        if save(file):
            accepted.append(file)
    for source_map in _referenced_maps(start_url, accepted, index, TOTAL_LIMIT - total):
        if save(source_map):
            accepted.append(source_map)
    for file in accepted:
        try:
            for mapped in _mapped_files(file):
                if not save(mapped):
                    break
        except (ValueError, UnicodeError, RecursionError):
            continue
    notes = []
    if limited:
        notes.append("Browser Sources reached its file count or size limit.")
    if skipped:
        notes.append(f"Chrome could not save the contents of {skipped} browser resources.")
    return notes


def _archive_name(file: dict) -> str:
    url = urlsplit(file["url"])
    original = file.get("name") or unquote(url.path)
    directory = "mapped" if file["kind"] == "mapped" else "sources"
    parts = [url.netloc, *original.replace("\\", "/").split("/")]
    safe = [re.sub(r"[^A-Za-z0-9._@+-]", "_", part)[:160] for part in parts if part and part not in {".", ".."}]
    if not original or original.endswith("/"):
        safe.append("index.html")
    return "/".join([directory, *safe])


def file_bytes(file: dict) -> bytes:
    if "data_base64" in file:
        return base64.b64decode(file["data_base64"], validate=True)
    return file["source"].encode()


def sources_zip(files: list[dict]) -> bytes:
    output = BytesIO()
    used = {"manifest.json"}
    manifest = []
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for index, file in enumerate(files):
            name = _archive_name(file)
            if name.lower() in used:
                name = f"{index + 1}-{name}"
            used.add(name.lower())
            archive.writestr(name, file_bytes(file))
            manifest.append({"file": name, "url": file["url"], "kind": file["kind"]})
        archive.writestr("manifest.json", json.dumps(manifest, indent=2))
    return output.getvalue()
