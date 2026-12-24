"""Bounded, read-only archive string search with source offsets and masking."""

import base64
import binascii
import hashlib
import math
import re
import threading
import time
import zipfile
from collections import Counter
from fnmatch import fnmatchcase
from typing import Literal

import regex
from fastapi import HTTPException
from pydantic import BaseModel, Field

from .binary_layout import binary_ranges, resolve_address

MIB = 1024 * 1024
MAX_MEMBER_BYTES = 256 * MIB
MAX_SEARCH_BYTES = 768 * MIB
MAX_SEARCH_SECONDS = 75
MAX_OCCURRENCES = 100_000
MAX_LOCATIONS = 100
MAX_DISPLAY = 256
MAX_BASE64_BYTES = 4 * MIB
_SEARCH_SLOTS = threading.BoundedSemaphore(2)
UTF16_RUN = regex.compile(rb"(?:[\x09\x0a\x0d\x20-\x7e]\x00){2,}")
BASE64_RUN = regex.compile(rb"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])")
OPAQUE_RUN = regex.compile(rb"[A-Za-z0-9+/_-]{32,}={0,2}")

CATEGORIES = {
    "url": rb"https?://[^\x00\s<>\x22\x27]{3,}",
    "host": rb"(?<![\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w.-])",
    "cloud_key": rb"(?:AIza[A-Za-z0-9_-]{35}|(?:AKIA|ASIA)[A-Z0-9]{16}|sk_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})",
    "pem": rb"-----BEGIN [A-Z0-9 ]{1,60}-----[\s\S]{0,1048576}?-----END [A-Z0-9 ]{1,60}-----",
    "jwt": rb"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}",
    "storage_key": rb"(?:FlutterSecureStorage|SharedPreferences|NSUserDefaults|UserDefaults|Keychain|(?:shared_preferences|secure_storage|storage_key|pref_key)[A-Za-z0-9_.:-]*)",
}
SECRET_PATTERNS = [
    regex.compile(CATEGORIES["cloud_key"]),
    regex.compile(CATEGORIES["jwt"]),
    regex.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"),
    regex.compile(rb"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|password|authorization|secret[_-]?key|aws_secret_access_key)[\x22\x27]?\s*[:=]\s*[\x22\x27]?([^\s\x22\x27,;<>]{4,})"),
    regex.compile(rb"(?i)https?://[^\s/@:]+:[^\s/@]+@"),
    regex.compile(rb"(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_=.:-]{8,}"),
]
SECRET_CATEGORIES = {"cloud_key", "jwt", "pem", "high_entropy"}


class SearchOptions(BaseModel):
    path_glob: str | None = None
    include_binary: bool = True
    context_bytes: int = Field(48, ge=0, le=256)
    max_hits: int = Field(50, ge=1, le=200)
    cursor: int = Field(0, ge=0, le=5000)
    member_cursor: int = Field(0, ge=0)
    decode: list[Literal["utf8", "utf16le", "base64"]] = Field(
        default_factory=lambda: ["utf8", "utf16le"], min_length=1, max_length=3)
    max_scan_bytes: int = Field(MAX_SEARCH_BYTES, ge=1, le=MAX_SEARCH_BYTES)


class ArtifactSearch(SearchOptions):
    query_regex: str = Field(min_length=1, max_length=2048)
    case_sensitive: bool = False
    literal: bool = False


class StringSearch(SearchOptions):
    category: Literal["all", "url", "host", "cloud_key", "pem", "jwt", "storage_key", "high_entropy"] = "all"
    min_length: int = Field(4, ge=1, le=4096)
    query: str | None = Field(None, max_length=1024)


class EntropySearch(SearchOptions):
    min_length: int = Field(64, ge=8, le=MIB)
    min_entropy: float = Field(3.5, ge=0, le=8)
    encoding: Literal["any", "base64", "hex"] = "any"


def _entropy(value):
    counts = Counter(value)
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


def _sensitive_spans(data):
    spans = []
    for pattern in SECRET_PATTERNS:
        for match in pattern.finditer(data, timeout=0.1):
            spans.append(match.span(1) if match.lastindex else match.span())
    for match in OPAQUE_RUN.finditer(data, timeout=0.1):
        if _entropy(match.group()) >= 3.5:
            spans.append(match.span())
    return sorted(spans)


def _display(data):
    return data.decode("utf-8", "backslashreplace")


def _render_redacted(window, left, right, spans):
    parts = []
    for first, last in sorted(spans):
        if last <= left or first >= right:
            continue
        if first > left:
            parts.append(window[left:first])
        parts.append(b"[redacted]")
        left = max(left, last)
    parts.append(window[left:right])
    return _display(b"".join(parts))


def _preview(data, start, stop, context, force_mask=False):
    # Inspect a wider window so substrings of recognized credentials are masked.
    try:
        if stop - start > 4096:
            # Never copy a huge opaque match into the context. Mask and sanitize
            # bounded neighboring bytes separately.
            before = data[max(0, start - context - 512):start]
            after = data[stop:min(len(data), stop + context + 512)]
            before_spans = _sensitive_spans(before)
            after_spans = _sensitive_spans(after)
            left = _render_redacted(before, max(0, len(before) - context), len(before), before_spans)
            right = _render_redacted(after, 0, min(len(after), context), after_spans)
            return "[redacted]", left + "[redacted]" + right, True
        window_start = max(0, start - context - 512)
        window_stop = min(len(data), max(stop, start + 1) + context + 512)
        window = data[window_start:window_stop]
        spans = _sensitive_spans(window)
        a, b = start - window_start, stop - window_start
        if force_mask:
            spans.append((a, b))
        masked = any(left < b and a < right for left, right in spans)
    except TimeoutError:
        return "[redacted]", "[redacted context]", True

    value = "[redacted]" if masked else _display(data[start:min(stop, start + MAX_DISPLAY)])
    context_end = b if masked else min(b, a + MAX_DISPLAY)
    context_value = _render_redacted(window, max(0, a - context),
                                     min(len(window), context_end + context), spans)
    return value, context_value, masked


def _view_preview(view, start, stop, context, force_mask):
    if isinstance(view, bytes):
        return _preview(view, start, stop, context, force_mask)
    left = max(0, start - context - 512)
    right = min(len(view), stop + context + 512)
    if stop - start > 4096:
        before = view[left:start].encode("utf-8")
        after = view[stop:right].encode("utf-8")
        return _preview(before + b"[redacted]" + after, len(before), len(before) + 10, context, True)
    data = view[left:right].encode("utf-8")
    byte_start = len(view[left:start].encode("utf-8"))
    byte_stop = byte_start + len(view[start:stop].encode("utf-8"))
    return _preview(data, byte_start, byte_stop, context, force_mask)


def _text_member(data):
    header = data[:4096]
    if header.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\0" in header:
        return False
    try:
        header.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _views(data, encodings, deadline, stats):
    if "utf8" in encodings:
        yield data, "utf8", 0, 1, None
    if "utf16le" in encodings:
        # A BOM identifies an entire UTF-16LE text file. Embedded binary
        # strings have no reliable Unicode boundaries, so use ASCII-compatible runs.
        text = None
        if data.startswith(b"\xff\xfe"):
            try:
                text = data[2:].decode("utf-16le")
            except UnicodeDecodeError:
                pass
        if text is not None:
            yield text, "utf16le", 2, None, None
        else:
            for run in UTF16_RUN.finditer(data, timeout=max(0.01, deadline - time.monotonic())):
                yield run.group()[::2], "utf16le", run.start(), 2, None
    if "base64" in encodings:
        for run in BASE64_RUN.finditer(data, timeout=max(0.01, deadline - time.monotonic())):
            if run.end() - run.start() > MAX_BASE64_BYTES:
                stats["oversized_base64_candidates"] += 1
                continue
            encoded = run.group()
            if len(encoded.rstrip(b"=")) % 4 == 1:
                continue
            try:
                decoded = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
            except (ValueError, binascii.Error):
                continue
            yield decoded, "base64", run.start(), 0, len(encoded)


def _compile(query, case_sensitive):
    try:
        return regex.compile(query, regex.VERSION1 | (0 if case_sensitive else regex.IGNORECASE))
    except regex.error as exc:
        raise HTTPException(422, detail={"code": "INVALID_REGEX", "message": str(exc)}) from exc


def _entropy_info(value, options):
    if len(value) < options.min_length:
        return None
    encoding = "hex" if len(value) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", value) else "base64"
    if encoding == "base64" and len(value.rstrip(b"=")) % 4 == 1:
        return None
    if options.encoding != "any" and encoding != options.encoding:
        return None
    entropy = _entropy(value)
    if entropy < options.min_entropy:
        return None
    return {"format": encoding, "entropy": round(entropy, 4), "size_bytes": len(value)}


def search_artifact(storage_path, options):
    query = options.query_regex.encode("utf-8")
    return _search(storage_path, options, _compile(regex.escape(query) if options.literal else query, options.case_sensitive))


def search_strings(storage_path, options):
    if options.category == "high_entropy":
        data = options.model_dump(exclude={"category", "query"})
        data["min_length"] = max(64, options.min_length)
        entropy_options = EntropySearch(**data)
        return find_high_entropy(storage_path, entropy_options, options.query)
    pattern = CATEGORIES.get(options.category, rb"[\x20-\x7e]{%d,}" % options.min_length)
    return _search(storage_path, options, _compile(pattern, False), category=options.category,
                   minimum=options.min_length, query=options.query)


def find_high_entropy(storage_path, options, query=None):
    return _search(storage_path, options, _compile(
        rb"[A-Za-z0-9+/_-]{%d,}={0,2}" % min(options.min_length, 64), True),
        category="high_entropy", entropy_options=options, query=query)


def _search(storage_path, options, pattern, *, category=None, minimum=1, query=None, entropy_options=None):
    if not _SEARCH_SLOTS.acquire(blocking=False):
        raise HTTPException(429, "Artifact search is busy; retry shortly")
    try:
        with zipfile.ZipFile(storage_path) as archive:
            return _scan(archive, options, pattern, category, minimum, query, entropy_options)
    except FileNotFoundError:
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    except zipfile.BadZipFile:
        raise HTTPException(500, "Stored archive is corrupt")
    finally:
        _SEARCH_SLOTS.release()


def _scan(archive, options, pattern, category, minimum, query, entropy_options):
    deadline = time.monotonic() + MAX_SEARCH_SECONDS
    entries = sorted(enumerate(archive.infolist()), key=lambda item: (item[1].filename, item[0]))
    entries = [(index, entry) for index, entry in entries if not entry.is_dir()
               and (not options.path_glob or fnmatchcase(entry.filename, options.path_glob))]
    groups = {}
    occurrences = scanned = scanned_bytes = 0
    skipped = []
    view_stats = {"oversized_base64_candidates": 0}
    omitted_groups = False
    next_member = None
    incomplete = None
    group_limit = options.cursor + options.max_hits + 1
    query_bytes = query.encode("utf-8").lower() if query else None
    unicode_pattern = _compile(pattern.pattern.decode("utf-8"), not bool(pattern.flags & regex.IGNORECASE))

    for position in range(options.member_cursor, len(entries)):
        index, entry = entries[position]
        if time.monotonic() >= deadline:
            next_member = position
            break
        if entry.file_size > min(MAX_MEMBER_BYTES, options.max_scan_bytes):
            skipped.append({"path": entry.filename, "reason": "member exceeds search size limit"})
            continue
        if scanned_bytes + entry.file_size > options.max_scan_bytes:
            next_member = position
            break
        try:
            with archive.open(entry) as stream:
                data = stream.read(MAX_MEMBER_BYTES + 1)
        except (RuntimeError, NotImplementedError, zipfile.BadZipFile) as exc:
            skipped.append({"path": entry.filename, "reason": str(exc)})
            continue
        scanned_bytes += len(data)
        if len(data) > MAX_MEMBER_BYTES:
            skipped.append({"path": entry.filename, "reason": "member exceeds 256 MiB limit"})
            continue
        if not options.include_binary and not _text_member(data):
            skipped.append({"path": entry.filename, "reason": "binary excluded"})
            continue
        scanned += 1
        _, ranges = binary_ranges(data)
        try:
            for view, encoding, source_start, stride, source_length in _views(data, options.decode, deadline, view_stats):
                if time.monotonic() >= deadline:
                    raise TimeoutError
                unicode_view = isinstance(view, str)
                active_pattern = unicode_pattern if unicode_view else pattern
                last_character = 0
                last_file_offset = source_start
                for match in active_pattern.finditer(view, timeout=max(0.01, deadline - time.monotonic())):
                    start, stop = match.span()
                    if stop - start < minimum:
                        continue
                    value = match.group().encode("utf-8") if unicode_view else match.group()
                    if query_bytes and query_bytes not in value.lower():
                        continue
                    extra = _entropy_info(value, entropy_options) if entropy_options else {}
                    if extra is None:
                        continue
                    occurrences += 1
                    if occurrences > MAX_OCCURRENCES or time.monotonic() >= deadline:
                        raise TimeoutError
                    key = hashlib.sha256(value).hexdigest()
                    if unicode_view:
                        offset = last_file_offset + len(view[last_character:start].encode("utf-16le"))
                        length = len(view[start:stop].encode("utf-16le"))
                        last_character, last_file_offset = stop, offset + length
                    elif stride:
                        offset = source_start + start * stride
                        length = (stop - start) * stride
                    else:
                        offset = source_start + (start // 3) * 4
                        length = min(source_length - (start // 3) * 4, ((stop + 2) // 3 - start // 3) * 4)
                    location = {"member_path": entry.filename, "entry_index": index, "file_offset": hex(offset),
                                "offset": offset, "length": len(value), "file_length": length, "encoding": encoding,
                                **resolve_address(ranges, offset, max(1, length))}
                    if encoding == "base64":
                        location.update(encoded_offset=source_start, decoded_offset=start)
                    if key not in groups:
                        if len(groups) >= group_limit:
                            omitted_groups = True
                            continue
                        visible, context, masked = _view_preview(view, start, stop, options.context_bytes,
                                                            category in SECRET_CATEGORIES)
                        groups[key] = {**location, **extra, "value": visible, "context": context, "masked": masked,
                                       "dedupe_key": key, "hit_count": 0, "locations": []}
                        if category:
                            groups[key]["category"] = category
                    group = groups[key]
                    # A match may be visible in one member but part of a credential elsewhere.
                    if not group["masked"] and group["hit_count"]:
                        _, _, masked = _view_preview(view, start, stop, options.context_bytes, category in SECRET_CATEGORIES)
                        if masked:
                            group.update(value="[redacted]", context="[redacted context]", masked=True)
                    group["hit_count"] += 1
                    if len(group["locations"]) < MAX_LOCATIONS:
                        group["locations"].append(location)
        except TimeoutError:
            incomplete = entry.filename
            next_member = position + 1 if position + 1 < len(entries) else None
            break

    ordered = list(groups.values())
    page = ordered[options.cursor:options.cursor + options.max_hits]
    for row in page:
        row["locations_truncated"] = row["hit_count"] > len(row["locations"])
    end = options.cursor + len(page)
    return {
        "results": page, "returned_count": len(page), "total_matches": len(groups),
        "total_matches_exact": not omitted_groups and incomplete is None and next_member is None and not skipped
                               and not view_stats["oversized_base64_candidates"],
        "hit_count": min(occurrences, MAX_OCCURRENCES), "next_cursor": end if end < len(groups) and end <= 5000 else None,
        "next_member_cursor": next_member, "member_cursor": options.member_cursor,
        "coverage": {"matched_members": len(entries), "scanned_members": scanned, "scanned_bytes": scanned_bytes,
                     "skipped_count": len(skipped), "skipped": skipped[:100], "incomplete_member": incomplete,
                     "time_or_hit_limit_reached": incomplete is not None, **view_stats},
        "truncated": omitted_groups or end < len(groups) or incomplete is not None or next_member is not None
                     or bool(skipped) or bool(view_stats["oversized_base64_candidates"]),
    }
