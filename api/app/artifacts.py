"""Access and lifecycle operations for original uploaded archives."""

import hashlib
import logging
import mimetypes
import os
import re
import zipfile
from contextlib import contextmanager
from fnmatch import fnmatchcase
from urllib.parse import quote

from fastapi import HTTPException
from fastapi.responses import StreamingResponse

CHUNK_SIZE = 256 * 1024


def file_sha256(path: str) -> str:
    with open(path, "rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def artifact_sha256(artifact):
    # Older database rows may predate upload-time hashing.
    if artifact.sha256:
        return artifact.sha256
    try:
        return file_sha256(artifact.storage_path)
    except OSError:
        return None



def delete_uploaded_scan(db, artifact, enqueue_cleanup):
    """Remove the scan's original volume file and its database records."""
    scan_id = artifact.id
    storage_path = artifact.storage_path

    # Flush cascading database deletes first so an error has not already
    # removed the original file. Keep the scan if the volume unlink fails.
    try:
        db.delete(artifact)
        db.flush()
        try:
            os.unlink(storage_path)
        except FileNotFoundError:
            pass  # Older scans may already have lost their original file.
        except OSError as exc:
            raise HTTPException(500, "Could not remove the uploaded app file; the scan was kept.") from exc
        db.commit()
    except Exception:
        db.rollback()
        raise

    # Cache cleanup is asynchronous. A broker failure after the scan and
    # upload were removed should not report the completed deletion as failed.
    try:
        enqueue_cleanup(scan_id)
    except Exception:
        logging.getLogger(__name__).exception("Could not queue worker cache cleanup for scan %s", scan_id)


def _storage_path(artifact):
    if not os.path.isfile(artifact.storage_path):
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    return artifact.storage_path


def _range(value: str | None, size: int):
    if value is None:
        return 0, size, 200
    match = re.fullmatch(r"bytes=([0-9]{0,20})-([0-9]{0,20})", value)
    if match and size:
        first, last = match.groups()
        if first:
            start = int(first)
            stop = min(int(last) + 1, size) if last else size
        else:
            start = max(0, size - int(last)) if last else size
            stop = size
        if start < stop:
            return start, stop, 206
    raise HTTPException(416, "Unsatisfiable or unsupported byte range",
                        headers={"Content-Range": f"bytes */{size}", "Accept-Ranges": "bytes"})


def _download(open_source, filename, size, range_header, digest=None):
    start, stop, status = _range(range_header, size)
    headers = {
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename, safe='')}",
        "Content-Length": str(stop - start),
        "Accept-Ranges": "bytes",
    }
    if status == 206:
        headers["Content-Range"] = f"bytes {start}-{stop - 1}/{size}"
    if digest:
        headers["X-Content-SHA256"] = digest
        headers["ETag"] = f'"{digest}"'

    def chunks():
        with open_source() as stream:
            stream.seek(start)
            remaining = stop - start
            while remaining:
                chunk = stream.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                yield chunk

    return StreamingResponse(chunks(), status_code=status, headers=headers,
                             media_type=mimetypes.guess_type(filename)[0] or "application/octet-stream")


def download_archive(artifact, range_header):
    path = _storage_path(artifact)
    digest = artifact.sha256 or file_sha256(path)
    return _download(lambda: open(path, "rb"), artifact.original_filename,
                     os.path.getsize(path), range_header, digest)


def download_member(artifact, member, range_header):
    path = _storage_path(artifact)
    try:
        with zipfile.ZipFile(path) as archive:
            info = archive.getinfo(member)
            if info.is_dir():
                raise KeyError(member)
    except KeyError:
        raise HTTPException(404, "File not found in archive")
    except zipfile.BadZipFile:
        raise HTTPException(500, "Stored archive is corrupt")

    @contextmanager
    def open_member():
        with zipfile.ZipFile(path) as archive, archive.open(member) as stream:
            yield stream

    return _download(open_member, member.rsplit("/", 1)[-1], info.file_size, range_header)


def archive_manifest(artifact, cursor, limit, path, glob, include_hashes):
    """List actual ZIP entries, including explicit directories and duplicate names."""
    storage = _storage_path(artifact)
    prefix = path.rstrip("/") + "/" if path else ""
    try:
        with zipfile.ZipFile(storage) as archive:
            entries = archive.infolist()
            matches = [
                (index, entry) for index, entry in enumerate(entries)
                if (not prefix or entry.filename.startswith(prefix))
                and (not glob or fnmatchcase(entry.filename, glob))
            ]
            matches.sort(key=lambda item: (item[1].filename, item[0]))
            results = []
            for index, entry in matches[cursor:cursor + limit]:
                row = {
                    "path": entry.filename, "entry_index": index,
                    "kind": "dir" if entry.is_dir() else "file",
                    "size_bytes": entry.file_size,
                }
                if include_hashes and not entry.is_dir():
                    with archive.open(entry) as stream:
                        row["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
                results.append(row)
    except zipfile.BadZipFile:
        raise HTTPException(500, "Stored archive is corrupt")
    next_cursor = cursor + len(results)
    return {"total": len(entries), "total_matches": len(matches), "results": results,
            "returned_count": len(results),
            "next_cursor": next_cursor if next_cursor < len(matches) else None}
