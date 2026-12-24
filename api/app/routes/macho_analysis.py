"""On-demand function indexes and decompilation scoped to a Mach-O member/slice."""

import json
import zipfile
from bisect import bisect_right
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..celery_client import celery_client
from ..artifact_search import _preview
from ..db import get_db
from ..macho import read_macho, resolve_member
from ..models import IPA, MachOMemberAnalysis, gen_id
from .jobs import _require_internal_token
from .macho_inspection import _archive_errors

router = APIRouter(tags=["macho-analysis"])
INDEX = -1
MAX_ADDRESS = (1 << 63) - 1
SUPPORTED_CPUS = {0x0100000C, 0x01000007}  # ARM64 and x86_64, little-endian 64-bit


class MemberRequest(BaseModel):
    member: str | None = None
    architecture: str | None = None
    slice_offset: int | None = Field(None, ge=0)
    address: int | None = Field(None, ge=0, le=MAX_ADDRESS)
    retry: bool = False


def _select_image(images, architecture, slice_offset):
    selected = [image for image in images if (not architecture or image["architecture"].casefold() == architecture.casefold())
                and (slice_offset is None or image["offset"] == slice_offset)]
    if not selected:
        raise HTTPException(404, "Requested Mach-O architecture or slice is absent")
    supported = [image for image in selected if image["cpu_type"] in SUPPORTED_CPUS and image["bits"] == 64 and image["byte_order"] == "little"]
    if not supported:
        raise HTTPException(422, "Function analysis currently supports little-endian ARM64/ARM64e and x86_64 Mach-O slices")
    if architecture and slice_offset is None and len(supported) > 1:
        raise HTTPException(409, "Multiple slices match this architecture; provide slice_offset from list_macho_members")
    priority = {"arm64": 0, "arm64v8": 1, "arm64.x1": 2, "arm64e": 3, "arm64e.x1": 4, "x86_64": 5, "x86_64h": 6}
    return min(supported, key=lambda image: (priority.get(image["architecture"], 10), image["offset"]))


def _functions(db, row):
    index = db.get(MachOMemberAnalysis, (row.ipa_id, row.member, row.slice_offset, INDEX))
    return json.loads(index.data_json)["functions"] if index and index.data_json else []


def _containing(functions, address):
    if not functions:
        return None
    pos = bisect_right(functions, address, key=lambda fn: fn["address"]) - 1
    if pos >= 0:
        fn = functions[pos]
        if address == fn["address"] or (fn.get("size_source") in ("function_starts", "snapshot_table") and fn.get("size") and address < fn["address"] + fn["size"]):
            return fn
    return None


def _result(db, row, query, offset, limit, lookup_address=None):
    image = json.loads(row.image_json)
    meta = {"member": row.member, "architecture": image["architecture"], "image_uuid": image["uuid"],
            "slice_offset": row.slice_offset, "image_base": image["image_base"]}
    if row.error:
        return {**meta, "status": "failed", "job_id": row.job_id, "error": row.error}
    if row.data_json is None:
        if datetime.utcnow() - row.started_at > timedelta(minutes=11):
            return {**meta, "status": "failed", "job_id": row.job_id, "error": "Mach-O analysis timed out; retry the request"}
        return {**meta, "status": "pending", "job_id": row.job_id}
    data = json.loads(row.data_json)
    if row.address == INDEX:
        functions = data["functions"]
        flutter_counts = ({"indexed_function_count": len(functions),
                           "recovered_name_count": sum(fn.get("name_source") == "dart_snapshot" for fn in functions)}
                          if data.get("flutter_index_version") else {})
        resolved = _containing(functions, lookup_address) if lookup_address is not None else None
        needle = query.casefold()
        if needle:
            functions = [fn for fn in functions if needle in fn["name"].casefold() or needle in hex(fn["address"])
                         or any(needle in alias.casefold() for alias in fn.get("aliases", []))]
        page = functions[offset:offset + limit]
        return {**meta, "status": "done", "job_id": row.job_id, "result": {
            **meta, **flutter_counts, "warnings": data.get("warnings", []), "total_matches": len(functions), "offset": offset,
            "returned_count": len(page), "truncated": offset + len(page) < len(functions),
            "next_offset": offset + len(page) if offset + len(page) < len(functions) else None, "results": page,
            **({"lookup_address": lookup_address, "resolved_function": resolved,
                "function_offset": lookup_address - resolved["address"] if resolved else None} if lookup_address is not None else {})}}
    # Resolve names only against the index for this exact member and slice.
    functions = _functions(db, row)
    containing = _containing(functions, data["address"])
    if containing:
        data["name"] = containing["name"]
    for call in data.get("calls_out", []):
        target = _containing(functions, call["target"])
        call["target_name"] = target["name"] if target else None
    callers = []
    for site in data.get("callers_in", []):
        caller = _containing(functions, site)
        callers.append({"address": site, "caller_name": caller["name"] if caller else None})
    data["callers_in"] = callers
    for item in data.get("object_pool_strings", []):
        raw = item["value"].encode("utf-8")
        item["value"], _, item["masked"] = _preview(raw, 0, len(raw), 0)
    return {**meta, "status": "done", "job_id": row.job_id, "result": {**data, **meta}}


@router.post("/api/ipas/{ipa_id}/macho-analysis")
def request_analysis(ipa_id: str, body: MemberRequest, query: str = "", offset: int = Query(0, ge=0),
                     limit: int = Query(50, ge=1, le=300), lookup_address: int | None = Query(None, ge=0, le=MAX_ADDRESS),
                     db: Session = Depends(get_db)):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")
    with _archive_errors(), zipfile.ZipFile(ipa.storage_path) as archive:
        info, _ = resolve_member(archive, body.member)
        with archive.open(info) as source:
            image = _select_image(read_macho(source, info.file_size), body.architecture, body.slice_offset)
        member = info.filename
    address = body.address if body.address is not None else INDEX
    if address != INDEX and image.get("encryption_id"):
        raise HTTPException(422, "This slice contains encrypted code; upload a decrypted build to decompile it")
    # Normalize an address inside a known function before looking up the cache.
    if address != INDEX:
        index = db.get(MachOMemberAnalysis, (ipa_id, member, image["offset"], INDEX))
        if index and index.data_json:
            fn = _containing(json.loads(index.data_json)["functions"], address)
            if fn:
                address = fn["address"]
    key = (ipa_id, member, image["offset"], address)
    row = db.get(MachOMemberAnalysis, key)
    if row:
        expired = datetime.utcnow() - row.started_at > timedelta(minutes=11)
        upgrade_flutter = (member.endswith("/Frameworks/App.framework/App") and row.data_json is not None
                           and json.loads(row.data_json).get("flutter_index_version" if address == INDEX
                                                          else "dart_decoder_version") != 2)
        if not upgrade_flutter and (row.data_json is not None or not body.retry or (not row.error and not expired)):
            return _result(db, row, query, offset, limit, lookup_address)
        # Claim the retry via an atomic compare-and-swap so concurrent callers
        # cannot replace each other's job ID or dispatch duplicate work.
        previous_id = row.job_id
        job_id = gen_id()
        updated = db.query(MachOMemberAnalysis).filter_by(ipa_id=ipa_id, member=member, slice_offset=image["offset"],
                                                        address=address, job_id=previous_id).filter(
            MachOMemberAnalysis.data_json.is_not(None) if upgrade_flutter else MachOMemberAnalysis.data_json.is_(None)
        ).update({"job_id": job_id, "data_json": None, "error": None, "started_at": datetime.utcnow()}, synchronize_session=False)
        db.commit()
        db.expire_all()
        row = db.get(MachOMemberAnalysis, key)
        if not updated:
            return _result(db, row, query, offset, limit, lookup_address)
    else:
        job_id = gen_id()
        row = MachOMemberAnalysis(ipa_id=ipa_id, member=member, slice_offset=image["offset"], address=address,
                                   job_id=job_id, image_json=json.dumps(image))
        db.add(row)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            return _result(db, db.get(MachOMemberAnalysis, key), query, offset, limit, lookup_address)
    try:
        celery_client.send_task("worker.tasks.analyze_macho_member", args=[ipa_id, job_id, ipa.storage_path, member,
                                image, None if address == INDEX else address])
    except Exception:
        row.error = "Could not queue Mach-O member analysis"
        db.commit()
        raise HTTPException(503, row.error)
    return _result(db, row, query, offset, limit, lookup_address)


@router.get("/api/ipas/{ipa_id}/macho-analysis/{job_id}")
def get_analysis(ipa_id: str, job_id: str, query: str = "", offset: int = Query(0, ge=0),
                 limit: int = Query(50, ge=1, le=300), lookup_address: int | None = Query(None, ge=0, le=MAX_ADDRESS),
                     db: Session = Depends(get_db)):
    row = db.query(MachOMemberAnalysis).filter_by(ipa_id=ipa_id, job_id=job_id).first()
    if not row:
        raise HTTPException(404, "Mach-O analysis job not found")
    return _result(db, row, query, offset, limit, lookup_address)


@router.post("/internal/macho-analysis/{job_id}/complete", dependencies=[Depends(_require_internal_token)])
def complete_analysis(job_id: str, payload: dict, db: Session = Depends(get_db)):
    row = db.query(MachOMemberAnalysis).filter_by(job_id=job_id).first()
    if row and row.data_json is None and row.error is None:
        error = payload.get("error")
        if error:
            row.error = str(error)
        elif not isinstance(payload.get("result"), dict):
            row.error = "Worker returned an invalid Mach-O analysis result"
        else:
            row.data_json = json.dumps(payload["result"], separators=(",", ":"))
        db.commit()
    return {"ok": True}
