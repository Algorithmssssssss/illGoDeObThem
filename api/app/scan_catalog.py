"""Mobile scan identity, lightweight protection hints and deterministic pairing."""

import json
import plistlib
import re
import zipfile
from datetime import datetime, timezone
from pathlib import PurePosixPath
from xml.parsers.expat import ExpatError

from .debug_symbols import _path_format
from .flutter_metadata import flutter_members


def primary_plist(records):
    """Only use the top-level application Info.plist for identity."""
    for record in sorted(records, key=lambda row: row.node_path):
        parts = record.node_path.removeprefix("Payload/").split("/")
        if len(parts) == 2 and parts[0].endswith(".app") and parts[1] == "Info.plist":
            try:
                value = json.loads(record.parsed_json)
                if isinstance(value, dict):
                    return value
            except (ValueError, TypeError):
                continue
    return None


def archive_info(storage_path):
    try:
        with zipfile.ZipFile(storage_path) as archive:
            for entry in archive.infolist():
                parts = entry.filename.split("/")
                if (len(parts) == 3 and parts[0] == "Payload" and parts[1].endswith(".app")
                        and parts[2] == "Info.plist" and entry.file_size <= 2 * 1024 * 1024):
                    value = plistlib.loads(archive.read(entry))
                    if isinstance(value, dict):
                        return value
    except (ValueError, TypeError, OSError, RuntimeError, zipfile.BadZipFile, ExpatError, plistlib.InvalidFileException):
        return None
    return None


def archive_protection_hints(archive, platform):
    names = sorted({entry.filename for entry in archive.infolist() if not entry.is_dir()})
    projprt = [name for name in names if "projprt" in name.casefold().split("/")
               or PurePosixPath(name).name.casefold() in {"libprojprt.so", "projprt.szip"}]
    toolchecker = [name for name in names if PurePosixPath(name).name.casefold() == "libtoolchecker.so"]
    flutter = flutter_members(archive, platform)
    symbols = [name for name in names if _path_format(name) in {"apple_symbols", "macho_dsym", "bcsymbolmap", "native_debug", "text_symbols", "linker_or_source_map"}]
    return {"available": True, "projprt": bool(projprt), "projprt_files": projprt[:100],
            "projprt_file_count": len(projprt), "libtoolchecker": bool(toolchecker),
            "libtoolchecker_files": toolchecker[:100], "flutter_aot": bool(flutter), "flutter_members": flutter[:100],
            "symbols_shipped": bool(symbols), "symbol_file_count": len(symbols), "symbol_files": symbols[:100]}


def protection_hints(storage_path, platform):
    try:
        with zipfile.ZipFile(storage_path) as archive:
            return archive_protection_hints(archive, platform)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile):
        return {"available": False}


def utc_naive(value):
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def matches_scan(row, app_name=None, bundle_or_package=None, version=None, since=None, status=None):
    def contains(value, query):
        return query is None or query.casefold() in (value or "").casefold()

    identifier = row.get("bundle_id") or row.get("package_name")
    timestamp = row.get("uploaded_at")
    if isinstance(timestamp, str):
        timestamp = datetime.fromisoformat(timestamp)
    return (contains(row.get("app_name"), app_name)
            and contains(identifier, bundle_or_package)
            and (version is None or row.get("version_name") == version)
            and (status is None or row.get("status") == status)
            and (since is None or (timestamp is not None and utc_naive(timestamp) >= utc_naive(since))))


def scan_order(row):
    timestamp = row.get("uploaded_at")
    if isinstance(timestamp, str):
        timestamp = datetime.fromisoformat(timestamp)
    return utc_naive(timestamp) if timestamp else datetime.min, row["id"]


def normalized_name(value):
    return re.sub(r"[^\w]", "", (value or "").casefold(), flags=re.UNICODE)


def select_pair(rows, platforms, explicit_identity=False):
    """Choose the newest complete group sharing app identity and exact version."""
    groups = {}
    for row in rows:
        name = normalized_name(row.get("app_name"))
        identifier = (row.get("bundle_id") or row.get("package_name") or "").casefold()
        version = row.get("version_name")
        if not version or (not name and not identifier and not explicit_identity):
            continue
        keys = [("explicit_platform_ids", "", version)] if explicit_identity else [
            (kind, value, version) for kind, value in (("app_name", name), ("bundle_or_package", identifier)) if value]
        for key in keys:
            groups.setdefault(key, {}).setdefault(row["platform"], []).append(row)
    candidates = []
    for key, by_platform in groups.items():
        if not all(platform in by_platform for platform in platforms):
            continue
        ordered = {platform: sorted(by_platform[platform], key=scan_order, reverse=True) for platform in platforms}
        selected = {platform: values[0] for platform, values in ordered.items()}
        timestamps = [scan_order(row) for row in selected.values()]
        counts = {platform: len(values) for platform, values in ordered.items()}
        # Prefer a complete pair with the newest older build, then the newer
        # build, with stable IDs as a final tie breaker.
        rank = (min(timestamps), max(timestamps), key[0] == "bundle_or_package", key)
        candidates.append((rank, key, selected, counts))
    if not candidates:
        latest = {}
        for row in sorted(rows, key=scan_order, reverse=True):
            latest.setdefault(row["platform"], row)
        return {"matched": False, "scans": {}, "latest_candidates": latest,
                "reason": "No complete group shares a recognized app identity and exact version."}
    _, key, selected, counts = max(candidates, key=lambda candidate: candidate[0])
    return {"matched": True, "selection_basis": key[0], "version": key[2], "scans": selected,
            "candidate_counts": counts, "matching_group_count": len(candidates)}
