"""Cross-platform scan discovery, protection profiles and inventory diffs."""

import json
import os
import threading
import zipfile
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..artifacts import artifact_sha256
from ..db import get_db
from ..mobile_workflow import MAX_SYMBOLS, android_signing, compare_archives, ios_signing, protection_profile
from ..models import APK, IPA, AndroidFlutterResult, PlistRecord, SymbolEntry
from ..scan_catalog import matches_scan, normalized_name, protection_hints, scan_order, select_pair
from ..security_inventory import ios_pins
from .apks import _apk_metadata
from .ipas import _ipa_metadata
from .package_security import _job
from .security_inventory import inventory_tls_pins

router = APIRouter(prefix="/api/mobile", tags=["mobile-workflow"])
Platform = Literal["ios", "android"]
Section = Literal["endpoints", "secrets", "symbols", "tls_pins", "plist_keys", "signing"]
_COMPARE_SLOTS = threading.BoundedSemaphore(1)


def _catalog(db, platforms):
    rows = []
    if "ios" in platforms:
        records = {}
        for item in db.query(PlistRecord).filter_by(kind="info").all():
            records.setdefault(item.ipa_id, []).append(item)
        rows.extend(_ipa_metadata(row, records.get(row.id, []), enrich=False).model_dump()
                    for row in db.query(IPA).all())
    if "android" in platforms:
        rows.extend(_apk_metadata(row, enrich=False).model_dump() for row in db.query(APK).all())
    return sorted(rows, key=scan_order, reverse=True)


def _enrich(db, row):
    artifact = db.get(IPA if row["platform"] == "ios" else APK, row["id"])
    if artifact:
        row["sha256"] = artifact_sha256(artifact)
        row["protection"] = protection_hints(artifact.storage_path, row["platform"])
    return row


@router.get("/scans")
def list_mobile_scans(platform: Platform | None = None, app_name: str | None = None,
                      bundle_or_package: str | None = None, version: str | None = None,
                      since: datetime | None = None, status: str | None = None,
                      offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=300),
                      db: Session = Depends(get_db)):
    rows = [row for row in _catalog(db, [platform] if platform else ["ios", "android"])
            if matches_scan(row, app_name, bundle_or_package, version, since, status)]
    page = [_enrich(db, row) for row in rows[offset:offset + limit]]
    end = offset + len(page)
    return {"results": page, "total_matches": len(rows), "next_offset": end if end < len(rows) else None,
            "returned_count": len(page)}


class PairRequest(BaseModel):
    app_name: str | None = None
    version: str | None = None
    bundle_or_package: str | None = None
    platforms: list[Platform] = Field(default_factory=lambda: ["ios", "android"], min_length=1, max_length=2)
    ios_bundle_id: str | None = None
    android_package: str | None = None
    since: datetime | None = None
    status: str = "ready"


@router.post("/find-latest-app-pair")
def find_latest_app_pair(body: PairRequest, db: Session = Depends(get_db)):
    platforms = list(dict.fromkeys(body.platforms))
    rows = []
    for row in _catalog(db, platforms):
        if not matches_scan(row, body.app_name, None, body.version, body.since, body.status):
            continue
        explicit = body.ios_bundle_id if row["platform"] == "ios" else body.android_package
        identifier = row.get("bundle_id") or row.get("package_name") or ""
        if explicit and identifier.casefold() != explicit.casefold():
            continue
        rows.append(row)
    if body.bundle_or_package:
        anchors = [row for row in rows if matches_scan(row, bundle_or_package=body.bundle_or_package)]
        anchor_platforms = {row["platform"] for row in anchors}
        anchor_ids = {(row["platform"], row["id"]) for row in anchors}
        anchor_names = {(normalized_name(row.get("app_name")), row.get("version_name")) for row in anchors
                        if normalized_name(row.get("app_name"))}
        # The supplied bundle/package can identify only one side of a pair.
        # Find its counterparts by actual app identity and exact version,
        # while preserving the supplied ID on the anchored platform.
        rows = [row for row in rows if (row["platform"], row["id"]) in anchor_ids or
                (row["platform"] not in anchor_platforms and
                 (normalized_name(row.get("app_name")), row.get("version_name")) in anchor_names)]
    result = select_pair(rows, platforms, explicit_identity=bool(body.ios_bundle_id and body.android_package))
    for row in (result.get("scans") or result.get("latest_candidates") or {}).values():
        _enrich(db, row)
    return result


class ScanRef(BaseModel):
    scan_id: str
    platform: Platform | None = None


def _resolve(db, ref, platform=None):
    if isinstance(ref, ScanRef):
        platform, ref = ref.platform or platform, ref.scan_id
    rows = [(candidate, db.get(model, ref)) for candidate, model in (("ios", IPA), ("android", APK))
            if platform is None or platform == candidate]
    matches = [(candidate, row) for candidate, row in rows if row is not None]
    if len(matches) > 1:
        raise HTTPException(409, "Scan ID exists on both platforms; specify platform")
    if not matches:
        raise HTTPException(404, "Scan not found")
    platform, row = matches[0]
    if not os.path.isfile(row.storage_path):
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    return platform, row


@router.post("/protection-profile")
def get_protection_profile(body: ScanRef, db: Session = Depends(get_db)):
    platform, artifact = _resolve(db, body)
    manifest = None
    warning = None
    if platform == "android":
        try:
            if artifact.security_manifest_json:
                manifest = {"summary": json.loads(artifact.security_manifest_json)}
            else:
                state = _job(artifact, "manifest", "base", False, db)
                if state["status"] != "done":
                    return state
                manifest = state["result"]
        except (HTTPException, ValueError) as exc:
            warning = f"Android manifest inspection unavailable: {type(exc).__name__}"
    try:
        with zipfile.ZipFile(artifact.storage_path) as archive:
            result = protection_profile(archive, platform, manifest)
    except (OSError, zipfile.BadZipFile):
        raise HTTPException(422, "Stored archive could not be opened")
    if warning:
        result["warnings"].append(warning)
    return {"status": "done", "result": {"scan_id": artifact.id, **result}}


class CompareRequest(BaseModel):
    a: str | ScanRef
    b: str | ScanRef
    platform_a: Platform | None = None
    platform_b: Platform | None = None
    sections: list[Section] = Field(default_factory=lambda: ["endpoints", "secrets", "symbols", "tls_pins", "plist_keys", "signing"],
                                    min_length=1, max_length=6)
    limit: int = Field(100, ge=1, le=300)
    path_glob_a: str | None = None
    path_glob_b: str | None = None
    include_entropy: bool = False


def _indexed_names(db, platform, artifact):
    names = set()
    if platform == "ios":
        for (name,) in db.query(SymbolEntry.name).filter_by(ipa_id=artifact.id).distinct().limit(MAX_SYMBOLS):
            if isinstance(name, str):
                names.add(name)
    else:
        rows = db.query(AndroidFlutterResult).filter_by(apk_id=artifact.id, address=-1).all()
        for row in rows:
            if not row.data_json:
                continue
            try:
                entries = json.loads(row.data_json)
                for item in entries:
                    if isinstance(item, dict) and isinstance(item.get("name"), str):
                        names.add(item["name"])
                    if len(names) >= MAX_SYMBOLS:
                        return names
            except (TypeError, ValueError):
                continue
    return names


def _android_evidence(db, artifact, sections):
    evidence, pending = {}, []
    if "tls_pins" in sections:
        try:
            state = inventory_tls_pins("apks", artifact.id, db=db)
            if state["status"] == "done":
                evidence["pins"] = state["result"]
            else:
                pending.append({"scan_id": artifact.id, "section": "tls_pins", "job_id": state.get("job_id")})
        except HTTPException as exc:
            evidence["pins"] = {"error": exc.detail}
    if "signing" in sections:
        try:
            state = _job(artifact, "signature", "", False, db)
            if state["status"] == "done":
                evidence["signing"] = android_signing(state["result"])
            else:
                pending.append({"scan_id": artifact.id, "section": "signing", "job_id": state.get("job_id")})
        except HTTPException as exc:
            evidence["signing"] = {"error": exc.detail}
    return evidence, pending


def _ios_evidence(archive, sections):
    evidence = {}
    for section, key, inspect in (("tls_pins", "pins", ios_pins), ("signing", "signing", ios_signing)):
        if section not in sections:
            continue
        try:
            evidence[key] = inspect(archive)
        except Exception as exc:
            evidence[key] = {"error": f"iOS {section} inspection unavailable: {type(exc).__name__}"}
    return evidence


@router.post("/compare-scans")
def compare_scans(body: CompareRequest, db: Session = Depends(get_db)):
    platform_a, artifact_a = _resolve(db, body.a, body.platform_a)
    platform_b, artifact_b = _resolve(db, body.b, body.platform_b)
    if (platform_a, artifact_a.id) == (platform_b, artifact_b.id):
        raise HTTPException(400, "Pick two different scans")
    sections = set(body.sections)
    evidence_a, pending_a = _android_evidence(db, artifact_a, sections) if platform_a == "android" else ({}, [])
    evidence_b, pending_b = _android_evidence(db, artifact_b, sections) if platform_b == "android" else ({}, [])
    if pending_a or pending_b:
        return {"status": "pending", "jobs": pending_a + pending_b}
    if not _COMPARE_SLOTS.acquire(blocking=False):
        raise HTTPException(429, "Mobile comparison is busy; retry shortly")
    try:
        with zipfile.ZipFile(artifact_a.storage_path) as archive_a, zipfile.ZipFile(artifact_b.storage_path) as archive_b:
            if platform_a == "ios":
                evidence_a = _ios_evidence(archive_a, sections)
            if platform_b == "ios":
                evidence_b = _ios_evidence(archive_b, sections)
            result = compare_archives(
                archive_a, archive_b, platform_a, platform_b, sections, body.limit, body.path_glob_a, body.path_glob_b,
                body.include_entropy, _indexed_names(db, platform_a, artifact_a) if "symbols" in sections else (),
                _indexed_names(db, platform_b, artifact_b) if "symbols" in sections else (),
                evidence_a.get("pins"), evidence_b.get("pins"), evidence_a.get("signing"), evidence_b.get("signing"),
            )
            return {"status": "done", "result": {
                "a": {"scan_id": artifact_a.id, "platform": platform_a, "filename": artifact_a.original_filename},
                "b": {"scan_id": artifact_b.id, "platform": platform_b, "filename": artifact_b.original_filename},
                "direction": "a_to_b", "sections": result,
            }}
    except (OSError, zipfile.BadZipFile):
        raise HTTPException(422, "Stored archive could not be opened")
    finally:
        _COMPARE_SLOTS.release()
