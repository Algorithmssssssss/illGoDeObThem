import hashlib
import json
import os
import uuid
import zipfile
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Header, Query
from sqlalchemy.orm import Session

from ..artifacts import archive_manifest, artifact_sha256, delete_uploaded_scan, download_archive, download_member
from ..celery_client import enqueue_analyze_apk, enqueue_cleanup_apk, enqueue_decompile_class
from ..config import settings
from ..db import get_db
from ..fileread import read_member_preview
from ..models import APK, AndroidJob, ApkFileTreeNode, ManifestRecord, DexClass, DecompiledSource
from ..scan_catalog import matches_scan, protection_hints
from ..schemas import (
    APKOut,
    ApkFileTreeNodeOut,
    ManifestOut,
    AndroidJobOut,
    DexClassesResponse,
    DexClassOut,
    ClassSourceOut,
    ClassSourceRequestResult,
    FilePreviewOut,
)

router = APIRouter(prefix="/api/apks", tags=["apks"])

CHUNK_SIZE = 1024 * 1024


@router.post("/upload", response_model=APKOut)
async def upload_apk(file: UploadFile = File(...), db: Session = Depends(get_db)):
    extension = os.path.splitext(file.filename or "")[1].lower()
    if extension not in {".apk", ".aab"}:
        raise HTTPException(400, "Only .apk or .aab files are accepted")

    os.makedirs(settings.uploads_dir, exist_ok=True)
    apk_id = uuid.uuid4().hex
    storage_path = os.path.join(settings.uploads_dir, f"{apk_id}{extension}")

    sha256 = hashlib.sha256()
    size = 0
    try:
        with open(storage_path, "wb") as out:
            while chunk := await file.read(CHUNK_SIZE):
                size += len(chunk)
                if size > settings.max_upload_bytes:
                    raise HTTPException(413, "File exceeds maximum allowed size")
                sha256.update(chunk)
                out.write(chunk)
        if extension == ".aab":
            try:
                with zipfile.ZipFile(storage_path) as bundle:
                    bundle.getinfo("BundleConfig.pb")
                    bundle.getinfo("base/manifest/AndroidManifest.xml")
            except (zipfile.BadZipFile, KeyError) as exc:
                raise HTTPException(400, "Invalid Android App Bundle") from exc
    except HTTPException:
        if os.path.exists(storage_path):
            os.remove(storage_path)
        raise

    apk = APK(
        id=apk_id,
        original_filename=file.filename,
        sha256=sha256.hexdigest(),
        size_bytes=size,
        storage_path=storage_path,
        status="pending",
    )
    db.add(apk)
    db.flush()

    job = AndroidJob(apk_id=apk.id, phase="extract", status="queued")
    db.add(job)
    db.commit()

    task_id = enqueue_analyze_apk(apk.id, job.id, storage_path)
    job.celery_task_id = task_id
    db.commit()

    return apk


@router.get("", response_model=list[APKOut])
def list_apks(app_name: str | None = None, package: str | None = None, version: str | None = None,
              since: datetime | None = None, status: str | None = None,
              limit: int | None = Query(None, ge=1, le=1000), db: Session = Depends(get_db)):
    results = []
    for apk in db.query(APK).order_by(APK.uploaded_at.desc(), APK.id.desc()).all():
        row = _apk_metadata(apk, enrich=False)
        if matches_scan(row.model_dump(), app_name, package, version, since, status):
            row.sha256 = artifact_sha256(apk)
            row.protection = protection_hints(apk.storage_path, "android")
            results.append(row)
            if limit is not None and len(results) >= limit:
                break
    return results


@router.get("/{apk_id}", response_model=APKOut)
def get_apk(apk_id: str, db: Session = Depends(get_db)):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "APK not found")
    return _apk_metadata(apk)


def _apk_metadata(apk, enrich=True):
    result = APKOut.model_validate(apk)
    if enrich:
        result.sha256 = artifact_sha256(apk)
        result.protection = protection_hints(apk.storage_path, "android")
    if apk.security_manifest_json:
        result.security_manifest_available = True
        for key, value in json.loads(apk.security_manifest_json).items():
            if key in type(result).model_fields:
                setattr(result, key, value)
    if apk.security_signature_json:
        signature = json.loads(apk.security_signature_json)
        result.signature_checked = True
        result.signature_verified = signature.get("verified")
        result.signer_cert_sha256 = signature.get("cert_sha256")
        result.signer_cert_sha256s = [signer["cert_sha256"] for signer in signature.get("signers", [])
                                      if signer.get("cert_sha256")]
    return result


@router.delete("/{apk_id}", status_code=204)
def delete_apk(apk_id: str, db: Session = Depends(get_db)):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "APK not found")

    delete_uploaded_scan(db, apk, enqueue_cleanup_apk)
    return None


@router.get("/{apk_id}/jobs", response_model=list[AndroidJobOut])
def list_jobs(apk_id: str, db: Session = Depends(get_db)):
    return db.query(AndroidJob).filter(AndroidJob.apk_id == apk_id).all()


@router.get("/{apk_id}/tree", response_model=list[ApkFileTreeNodeOut])
def get_tree(apk_id: str, db: Session = Depends(get_db)):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "APK not found")

    nodes = db.query(ApkFileTreeNode).filter(ApkFileTreeNode.apk_id == apk_id).all()
    by_path: dict[str, ApkFileTreeNodeOut] = {}
    for n in nodes:
        by_path[n.path] = ApkFileTreeNodeOut(
            path=n.path,
            name=n.name,
            kind=n.kind,
            size_bytes=n.size_bytes,
            mime_guess=n.mime_guess,
            is_main_binary=n.is_main_binary,
            children=[],
        )

    roots: list[ApkFileTreeNodeOut] = []
    for n in nodes:
        node_out = by_path[n.path]
        if n.parent_path and n.parent_path in by_path:
            by_path[n.parent_path].children.append(node_out)
        else:
            roots.append(node_out)

    def sort_children(node: ApkFileTreeNodeOut):
        node.children.sort(key=lambda c: (c.kind != "dir", c.name.lower()))
        for c in node.children:
            sort_children(c)

    roots.sort(key=lambda c: (c.kind != "dir", c.name.lower()))
    for r in roots:
        sort_children(r)

    return roots


@router.get("/{apk_id}/manifest", response_model=ManifestOut)
def get_manifest(apk_id: str, db: Session = Depends(get_db)):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "APK not found")
    record = db.query(ManifestRecord).filter(ManifestRecord.apk_id == apk_id).first()
    if not record:
        raise HTTPException(404, "Manifest not parsed yet")
    warnings = json.loads(apk.warnings_json) if apk.warnings_json else []
    return ManifestOut(parsed=json.loads(record.parsed_json), warnings=warnings)


@router.get("/{apk_id}/classes", response_model=DexClassesResponse)
def get_classes(
    apk_id: str,
    query: str | None = None,
    limit: int | None = None,
    offset: int = 0,
    db: Session = Depends(get_db),
):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "APK not found")

    # The web UI asks for the whole list (no query/limit); MCP and other API
    # clients can filter + page server-side, which matters a lot here because a
    # big multidex APK can hold tens of thousands of classes (tens of MB of
    # JSON) and fetching all of it just to search one name is wasteful.
    q = db.query(DexClass).filter(DexClass.apk_id == apk_id)
    if query:
        q = q.filter(DexClass.name.ilike(f"%{query}%"))
    total = q.count()

    q = q.order_by(DexClass.name)
    if offset:
        q = q.offset(offset)
    if limit is not None:
        q = q.limit(max(1, min(limit, 300)))

    records = q.all()
    classes = [
        DexClassOut(
            name=r.name,
            superclass=r.superclass,
            access_flags=r.access_flags,
            **json.loads(r.data_json),
        )
        for r in records
    ]
    warnings = json.loads(apk.warnings_json) if apk.warnings_json else []
    return DexClassesResponse(
        classes=classes,
        warnings=warnings,
        total_matches=total,
        returned_count=len(classes),
        truncated=len(classes) < total,
    )


@router.get("/{apk_id}/classes/{class_name}", response_model=DexClassOut)
def get_class(apk_id: str, class_name: str, db: Session = Depends(get_db)):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "APK not found")
    record = (
        db.query(DexClass)
        .filter(DexClass.apk_id == apk_id, DexClass.name == class_name)
        .first()
    )
    if not record:
        raise HTTPException(404, "Class not found")
    return DexClassOut(
        name=record.name,
        superclass=record.superclass,
        access_flags=record.access_flags,
        **json.loads(record.data_json),
    )


@router.post("/{apk_id}/classes/{class_name}/decompile", response_model=ClassSourceRequestResult)
def request_decompile(apk_id: str, class_name: str, db: Session = Depends(get_db)):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "APK not found")

    cached = (
        db.query(DecompiledSource)
        .filter(DecompiledSource.apk_id == apk_id, DecompiledSource.class_name == class_name)
        .first()
    )
    if cached:
        return ClassSourceRequestResult(
            cached=True,
            result=ClassSourceOut(
                class_name=cached.class_name,
                java_code=cached.java_code,
                java_error=cached.java_error,
                smali_code=cached.smali_code,
                smali_error=cached.smali_error,
                truncated=cached.truncated,
            ),
        )

    job = AndroidJob(apk_id=apk_id, phase="decompile", status="queued", context_class_name=class_name)
    db.add(job)
    db.commit()

    task_id = enqueue_decompile_class(apk_id, job.id, apk.storage_path, class_name)
    job.celery_task_id = task_id
    db.commit()

    return ClassSourceRequestResult(cached=False, job_id=job.id)


@router.get("/{apk_id}/classes/{class_name}/source", response_model=ClassSourceOut)
def get_class_source(apk_id: str, class_name: str, db: Session = Depends(get_db)):
    cached = (
        db.query(DecompiledSource)
        .filter(DecompiledSource.apk_id == apk_id, DecompiledSource.class_name == class_name)
        .first()
    )
    if not cached:
        raise HTTPException(404, "Not decompiled yet")
    return ClassSourceOut(
        class_name=cached.class_name,
        java_code=cached.java_code,
        java_error=cached.java_error,
        smali_code=cached.smali_code,
        smali_error=cached.smali_error,
        truncated=cached.truncated,
    )


@router.get("/{apk_id}/file", response_model=FilePreviewOut)
def get_file_preview(apk_id: str, path: str, db: Session = Depends(get_db)):
    apk = db.get(APK, apk_id)
    if not apk:
        raise HTTPException(404, "APK not found")
    try:
        preview = read_member_preview(apk.storage_path, path)
    except KeyError:
        raise HTTPException(404, "File not found in archive")
    except zipfile.BadZipFile:
        raise HTTPException(500, "Stored archive is corrupt")
    return preview


@router.get("/{apk_id}/file/download")
def download_file(apk_id: str, path: str, range_header: str | None = Header(None, alias="Range"),
                  db: Session = Depends(get_db)):
    artifact = db.get(APK, apk_id)
    if not artifact:
        raise HTTPException(404, "APK not found")
    return download_member(artifact, path, range_header)


@router.get("/{apk_id}/download")
def download_original(apk_id: str, range_header: str | None = Header(None, alias="Range"),
                      db: Session = Depends(get_db)):
    artifact = db.get(APK, apk_id)
    if not artifact:
        raise HTTPException(404, "APK not found")
    return download_archive(artifact, range_header)


@router.get("/{apk_id}/archive-manifest")
def get_archive_manifest(apk_id: str, cursor: int = Query(0, ge=0),
                         limit: int = Query(200, ge=1, le=1000), path: str | None = None,
                         glob: str | None = None, include_hashes: bool = False,
                         db: Session = Depends(get_db)):
    artifact = db.get(APK, apk_id)
    if not artifact:
        raise HTTPException(404, "APK not found")
    return archive_manifest(artifact, cursor, limit, path, glob, include_hashes)
