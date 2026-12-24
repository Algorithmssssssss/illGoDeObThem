"""Read-only debug symbol inventory, exposure and address resolution."""

import os
import struct
import zlib
import threading
import zipfile
from contextlib import contextmanager
from typing import Literal

from elftools.common.exceptions import ELFError, DWARFError
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..apple_debug_symbols import SymbolFormatError
from ..db import get_db
from ..debug_symbols import (
    SymbolIdentityError, _read, inventory, parse_artifact, summarize, symbolicate_addresses,
)
from ..macho import MachOError
from ..models import APK, IPA

router = APIRouter(prefix="/api/{collection}/{scan_id}", tags=["debug-symbols"])
Collection = Literal["ipas", "apks"]
_SLOTS = threading.BoundedSemaphore(2)


@contextmanager
def _archive(collection, scan_id, db):
    model = IPA if collection == "ipas" else APK
    artifact = db.get(model, scan_id)
    if not artifact:
        raise HTTPException(404, "Scan not found")
    if not os.path.isfile(artifact.storage_path):
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    if not _SLOTS.acquire(blocking=False):
        raise HTTPException(429, "Debug symbol inspection is busy; retry shortly")
    try:
        with zipfile.ZipFile(artifact.storage_path) as archive:
            yield archive
    except SymbolIdentityError as exc:
        raise HTTPException(409, detail={"code": "DEBUG_IDENTITY_MISMATCH", "message": str(exc)}) from exc
    except KeyError as exc:
        raise HTTPException(404, "Debug artifact or native member not found") from exc
    except (SymbolFormatError, MachOError, zipfile.BadZipFile, ELFError, DWARFError,
            struct.error, zlib.error, ValueError, RuntimeError, OSError) as exc:
        raise HTTPException(422, detail={"code": "DEBUG_SYMBOLS_UNAVAILABLE", "message": str(exc)}) from exc
    finally:
        _SLOTS.release()


@router.get("/symbol-files")
def list_symbol_files(collection: Collection, scan_id: str, query: str = Query("", max_length=512),
                      include_embedded: bool = True, offset: int = Query(0, ge=0),
                      limit: int = Query(100, ge=1, le=300), db: Session = Depends(get_db)):
    with _archive(collection, scan_id, db) as archive:
        rows, warnings = inventory(archive, include_embedded)
        filtered = [row for row in rows if query.casefold() in row["path"].casefold()]
        page = filtered[offset:offset + limit]
        end = offset + len(page)
        return {"total_matches": len(filtered), "total_size_bytes": sum(row["size_bytes"] for row in filtered),
                "results": page, "returned_count": len(page), "offset": offset,
                "next_offset": end if end < len(filtered) else None, "truncated": end < len(filtered) or bool(warnings),
                "warnings": warnings}


@router.get("/parse-symbols")
def parse_symbols(collection: Collection, scan_id: str, path: str, query: str = Query("", max_length=512),
                  architecture: str | None = None, slice_offset: int | None = Query(None, ge=0),
                  offset: int = Query(0, ge=0), limit: int = Query(200, ge=1, le=500), db: Session = Depends(get_db)):
    with _archive(collection, scan_id, db) as archive:
        return parse_artifact(_read(archive, path), path, query, offset, limit, architecture, slice_offset)


@router.get("/debug-exposure")
def summarize_debug_exposure(collection: Collection, scan_id: str, include_embedded: bool = True,
                             db: Session = Depends(get_db)):
    with _archive(collection, scan_id, db) as archive:
        return summarize(archive, include_embedded)


class SymbolicateRequest(BaseModel):
    addresses: list[int | str] = Field(min_length=1, max_length=100)
    member: str | None = None
    architecture: str | None = None
    slice_offset: int | None = Field(None, ge=0)
    symbol_path: str | None = None
    build_uuid: str | None = None
    build_id: str | None = None
    address_kind: Literal["virtual", "image_offset", "runtime"] = "virtual"
    runtime_base: int | str | None = None


def _address(value):
    try:
        address = int(value, 0) if isinstance(value, str) else value
    except ValueError:
        raise HTTPException(422, "Address must be an integer or hexadecimal string")
    if not isinstance(address, int) or not 0 <= address < 2**64:
        raise HTTPException(422, "Address is outside a 64-bit image address range")
    return address


@router.post("/symbolicate")
def symbolicate(collection: Collection, scan_id: str, body: SymbolicateRequest, db: Session = Depends(get_db)):
    addresses = [_address(value) for value in body.addresses]
    runtime = _address(body.runtime_base) if body.runtime_base is not None else None
    with _archive(collection, scan_id, db) as archive:
        return symbolicate_addresses(archive, "ios" if collection == "ipas" else "android", addresses,
                                    body.member, body.architecture, body.slice_offset, body.symbol_path,
                                    body.build_uuid, body.build_id, body.address_kind, runtime)
