"""Lazy per-library Flutter indexes and disassembly for both old and new scans."""

import json
import re
from bisect import bisect_right
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..celery_client import celery_client
from ..artifact_search import _preview
from ..db import get_db
from ..models import APK, AndroidFlutterResult, ApkFileTreeNode, gen_id
from ..reflutter_dump import read_flutter_names
from .android_jobs import _require_internal_token

router = APIRouter(tags=["android-flutter"])
INDEX = -1
NAMES_VERSION = 2


def _set_imported_name(fn, name):
    previous = fn["name"]
    if previous != name and not previous.startswith(("Flutter sub_", "Flutter VM sub_")):
        aliases = fn.setdefault("aliases", [])
        if previous not in aliases:
            aliases.append(previous)
        if name in aliases:
            aliases.remove(name)
    fn["name"] = name


class FlutterRequest(BaseModel):
    member: str
    address: int | None = Field(None, ge=0, le=2**53 - 1)
    retry: bool = False


def _detail(db, row):
    result = json.loads(row.data_json)
    index = db.get(AndroidFlutterResult, (row.apk_id, row.member, INDEX))
    if not index or not index.data_json:
        raise HTTPException(409, "Open the Flutter function list first")
    entries = json.loads(index.data_json)
    starts = [fn["address"] for fn in entries]

    def containing(address):
        pos = bisect_right(starts, address) - 1
        if pos >= 0 and address < starts[pos] + entries[pos]["size"]:
            return entries[pos]
        return None

    fn = containing(row.address)
    if fn:
        result["name"] = fn["name"]
    for call in result["calls_out"]:
        target = containing(call["target"])
        if target:
            call["target_name"] = target["name"]
    callers = []
    for site in result["callers_in"]:
        caller = containing(site)
        callers.append({
            "address": caller["address"] if caller else site,
            "caller_name": caller["name"] if caller else None,
        })
    result["callers_in"] = callers
    for item in result.get("object_pool_strings", []):
        raw = item["value"].encode("utf-8")
        item["value"], _, item["masked"] = _preview(raw, 0, len(raw), 0)
    return result


@router.post("/api/apks/{apk_id}/flutter")
def analyze_flutter(apk_id: str, body: FlutterRequest, db: Session = Depends(get_db)):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "Android scan not found")
    address = INDEX if body.address is None else body.address
    key = (apk_id, body.member, address)
    row = db.get(AndroidFlutterResult, key)
    # A legacy index may include manually imported names. Keep it available
    # until the replacement arrives, then overlay those names by address.
    expired = bool(row and datetime.utcnow() - row.started_at > timedelta(minutes=11))
    upgrade = (row and row.data_json and address == INDEX and row.names_version != NAMES_VERSION
               and (row.names_version != 0 or expired))
    upgrade_failed = row and address == INDEX and row.error and row.names_version != NAMES_VERSION
    upgrade_detail = row and row.data_json and address != INDEX and json.loads(row.data_json).get("dart_decoder_version") != 2
    if row and row.data_json and not upgrade and not upgrade_detail:
        if address != INDEX:
            return {"result": _detail(db, row)}
        if row.names_version == 0 and datetime.utcnow() - row.started_at < timedelta(minutes=11):
            return {"pending": True}
        return {"result": json.loads(row.data_json)}
    if row:
        if not upgrade and not upgrade_detail and not row.error and not expired:
            return {"pending": True}
        if not upgrade and not upgrade_detail and not upgrade_failed and not body.retry:
            message = row.error or "Flutter analysis timed out"
            if "NO_AOT_SYMBOLS" in message or "No Dart isolate AOT symbols" in message:
                from ..flutter_metadata import EXPECTED_SYMBOLS
                raise HTTPException(422, detail={"code": "NO_AOT_SYMBOLS", "message": message,
                                                 "expected_symbol_sets": EXPECTED_SYMBOLS,
                                                 "detected_symbols": message.partition("detected ")[2].split(", ") if "detected " in message else []})
            raise HTTPException(422, message)
        previous_id = row.job_id
        changes = {"job_id": gen_id(), "started_at": datetime.utcnow(), "error": None}
        if upgrade:
            changes["names_version"] = 0
        if upgrade_detail:
            changes["data_json"] = None
        updated = db.query(AndroidFlutterResult).filter_by(job_id=previous_id).filter(
            AndroidFlutterResult.data_json.is_not(None) if upgrade or upgrade_detail
            else AndroidFlutterResult.data_json.is_(None)
        ).update(changes, synchronize_session=False)
        db.commit()
        db.expire_all()
        if not updated:
            return {"pending": True}
        row = db.get(AndroidFlutterResult, key)
    else:
        if not re.fullmatch(r"(?:[^/]+/)?lib/[^/]+/libapp\.so", body.member):
            raise HTTPException(400, "Expected a Flutter libapp.so path")
        exists = db.query(ApkFileTreeNode.id).filter_by(apk_id=apk_id, path=body.member, kind="file").first()
        if not exists:
            raise HTTPException(404, "Flutter library not found in this scan")
        if address != INDEX:
            index = db.get(AndroidFlutterResult, (apk_id, body.member, INDEX))
            if not index or not index.data_json:
                raise HTTPException(409, "Open the Flutter function list first")
        row = AndroidFlutterResult(apk_id=apk_id, member=body.member, address=address)
        db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        if db.get(AndroidFlutterResult, key):
            return {"pending": True}
        raise
    try:
        celery_client.send_task("worker.tasks.android_flutter", args=[
            row.job_id, apk.storage_path, body.member, body.address,
        ])
    except Exception:
        if upgrade:
            row.names_version = None
        row.error = "Could not queue Flutter analysis"
        db.commit()
        raise HTTPException(503, row.error)
    return {"pending": True}


@router.post("/internal/android-jobs/{job_id}/flutter", dependencies=[Depends(_require_internal_token)])
def complete_flutter(job_id: str, payload: dict, db: Session = Depends(get_db)):
    row = db.query(AndroidFlutterResult).filter_by(job_id=job_id).first()
    if row and (not row.data_json or row.names_version == 0):
        row.error = payload.get("error")
        if not row.error:
            result = payload["result"]
            if row.address == INDEX:
                if row.data_json:
                    imported = {fn["address"]: fn["name"] for fn in json.loads(row.data_json)
                                if not fn["name"].startswith(("Flutter sub_", "Flutter VM sub_"))}
                    for fn in result:
                        if fn["address"] in imported:
                            _set_imported_name(fn, imported[fn["address"]])
                row.names_version = NAMES_VERSION
            row.data_json = json.dumps(result, separators=(",", ":"))
        elif row.address == INDEX:
            row.names_version = NAMES_VERSION
        db.commit()
    return {"ok": True}


@router.post("/api/apks/{apk_id}/functions/flutter-names")
async def import_names(apk_id: str, member: str, file: UploadFile = File(...), db: Session = Depends(get_db)):
    names = await read_flutter_names(file)
    row = db.get(AndroidFlutterResult, (apk_id, member, INDEX))
    if not row or not row.data_json:
        raise HTTPException(404, "Flutter index not found")
    entries = json.loads(row.data_json)
    matched = 0
    for fn in entries:
        if fn["address"] in names:
            _set_imported_name(fn, names[fn["address"]])
            matched += 1
    if not matched:
        raise HTTPException(400, "No matching offsets. Check the build and architecture of dump.dart.")
    row.data_json = json.dumps(entries, separators=(",", ":"))
    db.commit()
    return {"matched": matched, "offsets": len(names)}
