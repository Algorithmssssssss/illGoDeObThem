"""Read Mach-O metadata and code signatures from existing uploaded IPA archives."""

import zipfile
from contextlib import contextmanager

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..code_signature import inspect_slice_signature
from ..db import get_db
from ..macho import MachOError, hash_macho, list_members, read_macho, resolve_member
from ..models import IPA

router = APIRouter(prefix="/api/ipas", tags=["macho-inspection"])


def _storage_path(ipa_id: str, db: Session) -> str:
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")
    return ipa.storage_path


@contextmanager
def _archive_errors():
    try:
        yield
    except KeyError as exc:
        raise HTTPException(404, "IPA member not found") from exc
    except FileNotFoundError as exc:
        raise HTTPException(404, "Uploaded IPA archive is unavailable") from exc
    except (MachOError, zipfile.BadZipFile, NotImplementedError, RuntimeError) as exc:
        raise HTTPException(422, f"Could not inspect IPA member: {exc}") from exc


@router.get("/{ipa_id}/machos")
def list_macho_members(ipa_id: str, query: str = "", offset: int = Query(0, ge=0),
                       limit: int = Query(50, ge=1, le=200), include_hashes: bool = False,
                       db: Session = Depends(get_db)):
    with _archive_errors():
        return list_members(_storage_path(ipa_id, db), query, offset, limit, include_hashes)


@router.get("/{ipa_id}/macho-info")
def get_macho_info(ipa_id: str, member: str | None = None, db: Session = Depends(get_db)):
    with _archive_errors(), zipfile.ZipFile(_storage_path(ipa_id, db)) as archive:
        info, main = resolve_member(archive, member)
        with archive.open(info) as source:
            images = read_macho(source, info.file_size)
            digest = hash_macho(source, images)
        return {"member": info.filename, "is_main_binary": info.filename == main, "size_bytes": info.file_size,
                "sha256": digest, "architectures": images}


@router.get("/{ipa_id}/code-signature")
def inspect_code_signature(ipa_id: str, member: str | None = None, architecture: str | None = None,
                           include_hashes: bool = True, code_slot_offset: int = Query(0, ge=0),
                           code_slot_limit: int = Query(16, ge=0, le=200), include_raw_der: bool = False,
                           db: Session = Depends(get_db)):
    with _archive_errors(), zipfile.ZipFile(_storage_path(ipa_id, db)) as archive:
        info, main = resolve_member(archive, member)
        with archive.open(info) as source:
            images = read_macho(source, info.file_size)
            selected = [image for image in images if not architecture or image["architecture"].casefold() == architecture.casefold()]
            if not selected:
                raise HTTPException(404, "Requested architecture is absent from this member")
            digest = hash_macho(source, images) if include_hashes else None
            signatures = []
            for image in selected:
                signature = inspect_slice_signature(source, image, code_slot_offset, code_slot_limit, include_raw_der)
                signatures.append({**image, **signature})
        return {"member": info.filename, "is_main_binary": info.filename == main, "size_bytes": info.file_size,
                "sha256": digest, "architectures": signatures, "verification": "metadata_only"}
