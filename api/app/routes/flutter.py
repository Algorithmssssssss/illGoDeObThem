"""Cross-platform Flutter metadata and Dart object-table strings."""

import json
import struct
import zipfile
from datetime import datetime, timedelta
from typing import Literal

from elftools.common.exceptions import ELFError
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..artifact_search import _preview
from ..binary_layout import binary_ranges, resolve_address
from ..celery_client import celery_client
from ..db import get_db
from ..flutter_metadata import choose_member, inspect_flutter
from ..macho import read_macho
from ..models import APK, IPA, AndroidFlutterResult, MachOMemberAnalysis, gen_id
from .macho_analysis import _select_image

router = APIRouter(prefix="/api/{collection}/{scan_id}", tags=["flutter"])
Collection = Literal["ipas", "apks"]
STRINGS = -2


def _scan(collection, scan_id, db):
    artifact = db.get(IPA if collection == "ipas" else APK, scan_id)
    if not artifact:
        raise HTTPException(404, "Scan not found")
    return artifact, "ios" if collection == "ipas" else "android"


@router.get("/flutter-info")
def flutter_info(collection: Collection, scan_id: str, member: str | None = None,
                 architecture: str | None = None, slice_offset: int | None = Query(None, ge=0),
                 db: Session = Depends(get_db)):
    artifact, platform = _scan(collection, scan_id, db)
    try:
        with zipfile.ZipFile(artifact.storage_path) as archive:
            return inspect_flutter(archive, platform, member, architecture, slice_offset)
    except FileNotFoundError:
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    except (ELFError, ValueError, struct.error, zipfile.BadZipFile) as exc:
        raise HTTPException(422, detail={"code": "INVALID_AOT_LIBRARY", "message": str(exc)})


class StringRequest(BaseModel):
    member: str | None = None
    architecture: str | None = None
    slice_offset: int | None = Field(None, ge=0)
    query: str = Field("", max_length=1024)
    offset: int = Field(0, ge=0)
    limit: int = Field(50, ge=1, le=300)
    retry: bool = False


def _page(data, body, member_data, slice_offset, slice_size):
    groups = {}
    needle = body.query.casefold()
    for row in data["strings"]:
        text = row["value"]
        if needle and needle not in text.casefold():
            continue
        group = groups.setdefault(text, [])
        group.append(row["object_ref"])
    page = []
    ranges = binary_ranges(member_data)[1] if member_data is not None else []
    lookup_budget = 2 * 1024 * 1024 * 1024
    end_of_slice = slice_offset + slice_size
    for value, refs in list(groups.items())[body.offset:body.offset + body.limit]:
        raw = value.encode("utf-8")
        visible, _, masked = _preview(raw, 0, len(raw), 0)
        if value.startswith(("package:", "dart:")):
            category = "sdk" if value.startswith("dart:") else "third_party_or_app_package"
        elif "/.pub-cache/" in value or value.startswith(".pub-cache/"):
            category = "third_party"
        elif value.startswith("lib/"):
            category = "project_path_candidate"
        else:
            category = "string"
        locations = []
        searched_offsets = member_data is not None and len(raw) >= 4 and lookup_budget >= slice_size
        if searched_offsets:
            lookup_budget -= slice_size
            encodings = [("utf8", raw), ("utf16le", value.encode("utf-16le"))]
            try:
                latin = value.encode("latin-1")
                if latin != raw:
                    encodings.append(("latin1", latin))
            except UnicodeEncodeError:
                pass
            for encoding, literal in encodings:
                position = slice_offset
                for _ in range(8):
                    position = member_data.find(literal, position, end_of_slice)
                    if position < 0:
                        break
                    locations.append({"file_offset": hex(position), "offset": position, "encoding": encoding,
                                      **resolve_address(ranges, position, len(literal))})
                    position += len(literal)
        page.append({"value": visible, "masked": masked, "object_refs": refs[:100],
                     "hit_count": len(refs), "category": category, "length": len(raw),
                     "literal_locations": locations, "offset_kind": "literal_byte_match" if locations else None,
                     "offset_lookup_status": "found" if locations else "no_literal_match" if searched_offsets else "not_searched"})
    end = body.offset + len(page)
    return {"results": page, "total_matches": len(groups), "returned_count": len(page),
            "next_offset": end if end < len(groups) else None, "source": data["source"],
            "truncated": data["truncated"] or end < len(groups),
            "index_truncated": data["truncated"]}


@router.post("/flutter-strings")
def flutter_strings(collection: Collection, scan_id: str, body: StringRequest, db: Session = Depends(get_db)):
    artifact, platform = _scan(collection, scan_id, db)
    try:
        with zipfile.ZipFile(artifact.storage_path) as archive:
            member, _ = choose_member(archive, platform, body.member)
            info = archive.getinfo(member)
            if platform == "ios":
                with archive.open(info) as stream:
                    image = _select_image(read_macho(stream, info.file_size), body.architecture, body.slice_offset)
                if image.get("encryption_id"):
                    raise HTTPException(422, "Flutter slice contains encrypted code")
                model = MachOMemberAnalysis
                key = (scan_id, member, image["offset"], STRINGS)
                fields = dict(ipa_id=scan_id, member=member, slice_offset=image["offset"], address=STRINGS,
                              image_json=json.dumps(image))
                offset, size = image["offset"], image["size_bytes"]
            else:
                model = AndroidFlutterResult
                key = (scan_id, member, STRINGS)
                fields = dict(apk_id=scan_id, member=member, address=STRINGS)
                offset, size = 0, info.file_size
    except FileNotFoundError:
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    except (ValueError, zipfile.BadZipFile) as exc:
        raise HTTPException(422, str(exc))
    row = db.get(model, key)
    if row and row.data_json:
        member_data = None
        if info.file_size <= 256 * 1024 * 1024:
            with zipfile.ZipFile(artifact.storage_path) as archive:
                member_data = archive.read(member)
        return {"status": "done", "member": member, "slice_offset": offset,
                **_page(json.loads(row.data_json), body, member_data, offset, size)}
    if row:
        expired = datetime.utcnow() - row.started_at > timedelta(minutes=11)
        if not row.error and not expired:
            return {"status": "pending", "job_id": row.job_id}
        if not body.retry:
            raise HTTPException(422, detail={"code": "DART_STRINGS_UNAVAILABLE",
                                             "message": row.error or "Dart string extraction timed out"})
        previous = row.job_id
        job_id = gen_id()
        updated = db.query(model).filter_by(job_id=previous).filter(model.data_json.is_(None)).update(
            {"job_id": job_id, "error": None, "started_at": datetime.utcnow()}, synchronize_session=False)
        db.commit()
        if not updated:
            return {"status": "pending", "job_id": db.get(model, key).job_id}
    else:
        job_id = gen_id()
        db.add(model(**fields, job_id=job_id))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            return {"status": "pending", "job_id": db.get(model, key).job_id}
    try:
        celery_client.send_task("worker.tasks.flutter_strings",
                                args=[job_id, artifact.storage_path, member, platform, offset, size])
    except Exception:
        row = db.get(model, key)
        row.error = "Could not queue Flutter string extraction"
        db.commit()
        raise HTTPException(503, row.error)
    return {"status": "pending", "job_id": job_id}
