"""Cross-platform archive search API."""

import hashlib
import zipfile
from collections import Counter
from pathlib import PurePosixPath
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..artifact_search import (
    ArtifactSearch, EntropySearch, StringSearch, find_high_entropy, search_artifact, search_strings,
)
from ..binary_layout import binary_ranges_from_stream, resolve_address
from ..db import get_db
from ..models import IPA, APK

router = APIRouter(prefix="/api/{collection}/{scan_id}", tags=["artifact-search"])
Collection = Literal["ipas", "apks"]


def _artifact(collection, scan_id, db):
    artifact = db.get(IPA if collection == "ipas" else APK, scan_id)
    if not artifact:
        raise HTTPException(404, "Scan not found")
    return artifact


@router.post("/search")
def search(collection: Collection, scan_id: str, options: ArtifactSearch, db: Session = Depends(get_db)):
    return search_artifact(_artifact(collection, scan_id, db).storage_path, options)


@router.post("/search-strings")
def strings(collection: Collection, scan_id: str, options: StringSearch, db: Session = Depends(get_db)):
    return search_strings(_artifact(collection, scan_id, db).storage_path, options)


@router.post("/entropy")
def entropy(collection: Collection, scan_id: str, options: EntropySearch, db: Session = Depends(get_db)):
    return find_high_entropy(_artifact(collection, scan_id, db).storage_path, options)


@router.get("/binary-slice")
def read_binary_slice(collection: Collection, scan_id: str, path: str, offset: int = Query(0, ge=0),
                      length: int = Query(256, ge=1, le=65536), db: Session = Depends(get_db)):
    """Read a bounded uncompressed member-relative byte range as exact hex."""
    artifact = _artifact(collection, scan_id, db)
    try:
        with zipfile.ZipFile(artifact.storage_path) as archive:
            info = archive.getinfo(path)
            if info.is_dir():
                raise KeyError(path)
            if offset > info.file_size:
                raise HTTPException(416, "Offset is beyond the end of the archive member")
            with archive.open(info) as stream:
                kind, segments = binary_ranges_from_stream(stream, info.file_size)
                stream.seek(offset)
                data = stream.read(length)
    except FileNotFoundError:
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    except KeyError:
        raise HTTPException(404, "File not found in archive")
    except zipfile.BadZipFile:
        raise HTTPException(500, "Stored archive is corrupt")
    except (RuntimeError, NotImplementedError):
        raise HTTPException(422, "Archive member cannot be decoded")
    end = offset + len(data)
    return {
        "member_path": path, "format": kind, "offset": offset, "file_offset": hex(offset),
        "size_bytes": info.file_size, "length": len(data), "hex": data.hex(),
        "sha256": hashlib.sha256(data).hexdigest(), "segments": segments,
        "next_offset": end if end < info.file_size else None,
        **resolve_address(segments, offset, max(1, len(data))),
    }


@router.get("/artifact-summary")
def artifact_summary(collection: Collection, scan_id: str, db: Session = Depends(get_db)):
    artifact = _artifact(collection, scan_id, db)
    try:
        with zipfile.ZipFile(artifact.storage_path) as archive:
            entries = archive.infolist()
    except FileNotFoundError:
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    except zipfile.BadZipFile:
        raise HTTPException(500, "Stored archive is corrupt")
    files = [entry for entry in entries if not entry.is_dir()]
    extensions = Counter()
    abis = Counter()
    frameworks = set()
    debug_files = []
    protected_files = []
    large_files = []

    def item(entry):
        return {"path": entry.filename, "size_bytes": entry.file_size}

    for entry in files:
        path = PurePosixPath(entry.filename)
        extension = path.suffix.lower() or "(none)"
        extensions[extension] += 1
        parts = path.parts
        for index, part in enumerate(parts[:-1]):
            if part == "lib" and parts[index + 1] in {"arm64-v8a", "armeabi-v7a", "x86", "x86_64", "riscv64", "armeabi"}:
                abis[parts[index + 1]] += 1
            if part.endswith(".framework"):
                frameworks.add("/".join(parts[:index + 1]))
        if extension in {".symbols", ".bcsymbolmap", ".dwarf", ".map"} or any(part.endswith(".dSYM") for part in parts):
            debug_files.append(item(entry))
        if extension in {".odex", ".vdex", ".szip"} or "projprt" in entry.filename.lower() or "libtoolchecker.so" == path.name.lower():
            protected_files.append(item(entry))
        if entry.file_size >= 10 * 1024 * 1024:
            large_files.append(item(entry))

    def inventory(items):
        return {"count": len(items), "size_bytes": sum(row["size_bytes"] for row in items),
                "results": sorted(items, key=lambda row: (-row["size_bytes"], row["path"]))[:100]}

    return {"total_entries": len(entries), "file_count": len(files), "directory_count": len(entries) - len(files),
            "uncompressed_size_bytes": sum(entry.file_size for entry in files),
            "compressed_size_bytes": sum(entry.compress_size for entry in files),
            "extensions": dict(extensions.most_common()), "abis": dict(abis.most_common()),
            "framework_count": len(frameworks), "frameworks": sorted(frameworks)[:100],
            "debug_files": inventory(debug_files), "protected_container_candidates": inventory(protected_files),
            "large_files": inventory(large_files)}
