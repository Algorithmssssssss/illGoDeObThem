"""Read-only ELF library inspection endpoints for uploaded Android archives."""

import os
import struct
import threading
import zipfile
from contextlib import contextmanager
from typing import Literal

from capstone import CsError
from elftools.common.exceptions import ELFError
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..android_elf import AmbiguousElfMember, ElfImage, ElfInspectionError, list_members, resolve_member
from ..db import get_db
from ..models import APK

router = APIRouter(prefix="/api/apks/{apk_id}", tags=["android-elf"])
_SLOTS = threading.BoundedSemaphore(2)


@contextmanager
def _archive(apk_id, db):
    artifact = db.get(APK, apk_id)
    if not artifact:
        raise HTTPException(404, "Android scan not found")
    if not os.path.isfile(artifact.storage_path):
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    if not _SLOTS.acquire(blocking=False):
        raise HTTPException(429, "ELF inspection is busy; retry shortly")
    try:
        with zipfile.ZipFile(artifact.storage_path) as archive:
            yield archive
    except AmbiguousElfMember as exc:
        raise HTTPException(409, detail={"code": "AMBIGUOUS_ELF_MEMBER", "message": str(exc), "members": exc.members}) from exc
    except ElfInspectionError as exc:
        raise HTTPException(422, detail={"code": "ELF_INSPECTION_FAILED", "message": str(exc)}) from exc
    except (ELFError, CsError, struct.error, ValueError, TypeError, IndexError, KeyError, OSError,
            RuntimeError, AssertionError, zipfile.BadZipFile) as exc:
        raise HTTPException(422, detail={"code": "INVALID_ELF", "message": f"ELF inspection failed: {type(exc).__name__}"}) from exc
    finally:
        _SLOTS.release()


def _image(archive, member, abi):
    try:
        info, data = resolve_member(archive, member, abi)
    except KeyError:
        raise HTTPException(404, "ELF member not found")
    return ElfImage(data, info.filename)


@router.get("/elf-members")
def list_elf_members(apk_id: str, query: str = Query("", max_length=512), abi: str | None = None,
                     architecture: str | None = None, offset: int = Query(0, ge=0),
                     limit: int = Query(100, ge=1, le=300), include_hashes: bool = False, db: Session = Depends(get_db)):
    with _archive(apk_id, db) as archive:
        return list_members(archive, query, abi, architecture, offset, limit, include_hashes)


@router.get("/elf-info")
def get_elf_info(apk_id: str, member: str = Query(..., min_length=1, max_length=4096),
                 abi: str | None = None, db: Session = Depends(get_db)):
    with _archive(apk_id, db) as archive:
        return _image(archive, member, abi).info()


@router.get("/native-functions")
def list_native_functions(apk_id: str, member: str = Query(..., min_length=1, max_length=4096),
                          abi: str | None = None, query: str = Query("", max_length=512),
                          kind: Literal["defined", "imports", "exports", "all"] = "defined",
                          include_unwind: bool = True, offset: int = Query(0, ge=0, le=500000),
                          limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    with _archive(apk_id, db) as archive:
        return _image(archive, member, abi).function_page(query, kind, offset, limit, include_unwind)


class DisassembleRequest(BaseModel):
    member: str = Field(min_length=1, max_length=4096)
    abi: str | None = None
    address: int | str | None = None
    name: str | None = Field(None, max_length=4096)
    count: int = Field(32, ge=1, le=512)
    address_kind: Literal["virtual", "file_offset", "image_offset", "runtime"] = "virtual"
    runtime_base: int | str | None = None
    mode: Literal["auto", "arm", "thumb"] = "auto"


def _address(value):
    if value is None:
        return None
    try:
        number = int(value, 0) if isinstance(value, str) else value
    except ValueError:
        raise HTTPException(422, "Address must be an integer or hexadecimal string")
    if not 0 <= number < 2**64:
        raise HTTPException(422, "Address is outside the unsigned 64-bit range")
    return number


@router.post("/disassemble-native")
def disassemble_native(apk_id: str, body: DisassembleRequest, db: Session = Depends(get_db)):
    with _archive(apk_id, db) as archive:
        image = _image(archive, body.member, body.abi)
        return image.disassemble(_address(body.address), body.count, body.address_kind, _address(body.runtime_base),
                                 body.mode, body.name)


@router.get("/elf-strings")
def get_elf_strings(apk_id: str, member: str = Query(..., min_length=1, max_length=4096),
                    abi: str | None = None, query: str = Query("", max_length=512),
                    min_length: int = Query(4, ge=2, le=4096),
                    encoding: Literal["all", "ascii", "utf16le", "utf16be"] = "all",
                    section: str | None = Query(None, max_length=512), scope: Literal["all", "loaded"] = "all",
                    offset: int = Query(0, ge=0, le=500000), limit: int = Query(100, ge=1, le=300),
                    db: Session = Depends(get_db)):
    with _archive(apk_id, db) as archive:
        return _image(archive, member, abi).strings(query, min_length, encoding, section, scope, offset, limit)
