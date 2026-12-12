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
from ..db import get_db
from ..models import APK, AndroidFlutterResult, ApkFileTreeNode, gen_id
from ..reflutter_dump import read_flutter_names
from .android_jobs import _require_internal_token

router = APIRouter(tags=["android-flutter"])
INDEX = -1
NAMES_VERSION = 1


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
    upgrade = row and row.data_json and address == INDEX and row.names_version is None
    upgrade_detail = row and row.data_json and address != INDEX and "dart_error" not in json.loads(row.data_json)
    if row and row.data_json and not upgrade and not upgrade_detail:
        if address != INDEX:
            return {"result": _detail(db, row)}
        if row.names_version == 0 and datetime.utcnow() - row.started_at < timedelta(minutes=11):
            return {"pending": True}
        return {"result": json.loads(row.data_json)}
    if row:
        expired = datetime.utcnow() - row.started_at > timedelta(minutes=11)
        if not upgrade and not upgrade_detail and not row.error and not expired:
            return {"pending": True}
        if not upgrade and not upgrade_detail and not body.retry:
            raise HTTPException(422, row.error or "Flutter analysis timed out")
        if upgrade:
            row.names_version = 0
        if upgrade_detail:
            row.data_json = None
        row.job_id = gen_id()
        row.started_at = datetime.utcnow()
        row.error = None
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
        elif row.data_json:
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
