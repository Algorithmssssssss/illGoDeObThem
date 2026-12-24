"""Static package security endpoints for APK/AAB and IPA scans."""

import json
import os
import re
import zipfile
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..celery_client import celery_client
from ..db import get_db
from ..ios_package import decode_plist_value, package_security, provisioning_profile, search_plists
from ..models import APK, IPA, AndroidPackageResult, gen_id
from ..package_redaction import mask_text, sanitize, sanitize_xml
from .android_jobs import _require_internal_token

router = APIRouter(tags=["package-security"])


def _apk(apk_id, db):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "Android scan not found")
    if not os.path.isfile(apk.storage_path):
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    return apk


def _ipa(ipa_id, db):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "iOS scan not found")
    if not os.path.isfile(ipa.storage_path):
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    return ipa


def _job(apk, operation, argument, retry, db):
    key = (apk.id, operation, argument)
    row = db.get(AndroidPackageResult, key)
    if row and row.data_json is not None:
        return {"status": "done", "result": json.loads(row.data_json)}
    if row:
        expired = datetime.utcnow() - row.started_at > timedelta(minutes=11)
        if not row.error and not expired:
            return {"status": "pending", "job_id": row.job_id}
        if not retry:
            raise HTTPException(404 if row.error_code == "RESOURCE_NOT_FOUND" else 422,
                                detail={"code": row.error_code or "PACKAGE_ANALYSIS_FAILED",
                                        "message": row.error or "Package analysis timed out"})
        job_id = gen_id()
        changed = db.query(AndroidPackageResult).filter_by(job_id=row.job_id).filter(
            AndroidPackageResult.data_json.is_(None)).update(
                {"job_id": job_id, "started_at": datetime.utcnow(), "error": None, "error_code": None},
                synchronize_session=False)
        db.commit()
        if not changed:
            return {"status": "pending", "job_id": db.get(AndroidPackageResult, key).job_id}
    else:
        job_id = gen_id()
        db.add(AndroidPackageResult(apk_id=apk.id, operation=operation, argument=argument, job_id=job_id))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            return {"status": "pending", "job_id": db.get(AndroidPackageResult, key).job_id}
    try:
        celery_client.send_task("worker_android.tasks.package_security",
                                args=[job_id, apk.storage_path, operation, argument], queue="android")
    except Exception:
        row = db.get(AndroidPackageResult, key)
        row.error = "Could not queue Android package analysis"
        db.commit()
        raise HTTPException(503, row.error)
    return {"status": "pending", "job_id": job_id}


def _xml_response(state):
    if state["status"] == "done":
        raw = state["result"]
        result = sanitize({key: value for key, value in raw.items() if key != "xml"})
        try:
            result["xml"] = sanitize_xml(raw["xml"])
        except ET.ParseError as exc:
            raise HTTPException(422, "Decoded Android XML is not well formed") from exc
        return {"status": "done", "result": result}
    return state


@router.post("/api/apks/{apk_id}/manifest-xml")
def manifest_xml(apk_id: str, module: str = Query("base", pattern=r"^[\w.-]{1,128}$"),
                 retry: bool = False, db: Session = Depends(get_db)):
    return _xml_response(_job(_apk(apk_id, db), "manifest", module, retry, db))


@router.post("/api/apks/{apk_id}/resources")
def android_resources(apk_id: str, query: str = Query("", max_length=512), type: str | None = None,
                      offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200),
                      retry: bool = False, db: Session = Depends(get_db)):
    state = _job(_apk(apk_id, db), "resources", "", retry, db)
    if state["status"] != "done":
        return state
    data = state["result"]
    needle = query.casefold()
    if re.fullmatch(r"@(?:0x)?[0-9a-f]{8}", needle):
        needle = "0x" + needle[1:].removeprefix("0x")
    rows = [row for row in data["resources"] if (not type or row["type"].casefold() == type.casefold())
            and (not needle or needle in json.dumps(row, ensure_ascii=False).casefold())]
    page = []
    for row in rows[offset:offset + limit]:
        output = sanitize(row)
        for item in output.get("values", []):
            item["value"] = mask_text(item.get("value"), row["name"])
        page.append(output)
    end = offset + len(page)
    return {"status": "done", "result": {
        "results": page, "total_matches": len(rows), "total_resources": data["total_resources"],
        "returned_count": len(page), "next_offset": end if end < len(rows) else None,
        "truncated": end < len(rows) or data["index_truncated"] or data.get("values_budget_exhausted", False),
        "index_truncated": data["index_truncated"], "values_budget_exhausted": data.get("values_budget_exhausted", False),
        "source": data["source"],
    }}


@router.post("/api/apks/{apk_id}/resource-xml")
def android_resource_xml(apk_id: str, path: str = Query(..., min_length=1, max_length=4096),
                         retry: bool = False, db: Session = Depends(get_db)):
    apk = _apk(apk_id, db)
    # Only actual regular archive members are ever passed to the worker.
    try:
        with zipfile.ZipFile(apk.storage_path) as archive:
            info = archive.getinfo(path)
            if info.is_dir():
                raise KeyError(path)
    except KeyError:
        raise HTTPException(404, "Resource XML path not found")
    except zipfile.BadZipFile:
        raise HTTPException(422, "Stored Android archive is corrupt")
    return _xml_response(_job(apk, "resource_xml", path, retry, db))


@router.post("/api/apks/{apk_id}/verify-signature")
def android_signature(apk_id: str, retry: bool = False, db: Session = Depends(get_db)):
    return _job(_apk(apk_id, db), "signature", "", retry, db)


@router.post("/internal/android-package/{job_id}/complete", dependencies=[Depends(_require_internal_token)])
def complete_package(job_id: str, payload: dict, db: Session = Depends(get_db)):
    row = db.query(AndroidPackageResult).filter_by(job_id=job_id).first()
    if not row or row.data_json is not None or row.error:
        return {"ok": True}
    result = payload.get("result")
    if not isinstance(result, dict):
        row.error = str(payload.get("error") or "Invalid package analysis response")
        row.error_code = payload.get("code") or "PACKAGE_ANALYSIS_FAILED"
    else:
        row.data_json = json.dumps(result, separators=(",", ":"))
        apk = db.get(APK, row.apk_id)
        if apk and row.operation == "manifest" and row.argument == "base":
            apk.security_manifest_json = json.dumps(result.get("summary", {}))
        elif apk and row.operation == "signature":
            apk.security_signature_json = json.dumps(result)
    db.commit()
    return {"ok": True}


@router.get("/api/ipas/{ipa_id}/provisioning-profile")
def ios_profile(ipa_id: str, path: str | None = None, db: Session = Depends(get_db)):
    try:
        with zipfile.ZipFile(_ipa(ipa_id, db).storage_path) as archive:
            return provisioning_profile(archive, path)
    except zipfile.BadZipFile:
        raise HTTPException(422, "Stored IPA archive is corrupt")


@router.get("/api/ipas/{ipa_id}/package-security")
def ios_security(ipa_id: str, db: Session = Depends(get_db)):
    try:
        with zipfile.ZipFile(_ipa(ipa_id, db).storage_path) as archive:
            return package_security(archive)
    except zipfile.BadZipFile:
        raise HTTPException(422, "Stored IPA archive is corrupt")


class PlistSearch(BaseModel):
    keys: list[str] | None = Field(None, max_length=100)
    path_glob: str | None = None
    offset: int = Field(0, ge=0)
    limit: int = Field(50, ge=1, le=200)


@router.post("/api/ipas/{ipa_id}/search-plists")
def ios_search_plists(ipa_id: str, body: PlistSearch, db: Session = Depends(get_db)):
    try:
        with zipfile.ZipFile(_ipa(ipa_id, db).storage_path) as archive:
            return search_plists(archive, body.keys, body.path_glob, body.offset, body.limit)
    except zipfile.BadZipFile:
        raise HTTPException(422, "Stored IPA archive is corrupt")


@router.get("/api/ipas/{ipa_id}/decode-plist-value")
def ios_decode_plist(ipa_id: str, path: str, key: str,
                     encoding: Literal["auto", "base64", "dart_defines"] = "auto", db: Session = Depends(get_db)):
    try:
        with zipfile.ZipFile(_ipa(ipa_id, db).storage_path) as archive:
            return decode_plist_value(archive, path, key, encoding)
    except zipfile.BadZipFile:
        raise HTTPException(422, "Stored IPA archive is corrupt")
