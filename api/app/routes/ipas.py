import hashlib
import json
import os
import uuid
import zipfile
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Header, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..artifacts import archive_manifest, artifact_sha256, delete_uploaded_scan, download_archive, download_member
from ..celery_client import enqueue_analyze_ipa, enqueue_cleanup_binary, enqueue_disassemble_function
from ..config import settings
from ..db import get_db
from ..fileread import read_member_preview
from ..models import IPA, Job, FileTreeNode, PlistRecord, ObjCClass, DisasmResult, SymbolEntry
from ..reflutter_dump import read_flutter_names
from ..services import get_merged_functions
from ..scan_catalog import archive_info, matches_scan, primary_plist, protection_hints
from ..schemas import (
    IPAOut,
    FileTreeNodeOut,
    PlistOut,
    JobOut,
    FilePreviewOut,
    ObjCClassesResponse,
    ObjCClassOut,
    FunctionOut,
    DisasmOut,
    DisasmRequestResult,
)

router = APIRouter(prefix="/api/ipas", tags=["ipas"])

CHUNK_SIZE = 1024 * 1024


@router.post("/upload", response_model=IPAOut)
async def upload_ipa(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename.lower().endswith(".ipa"):
        raise HTTPException(400, "Only .ipa files are accepted")

    os.makedirs(settings.uploads_dir, exist_ok=True)
    ipa_id = uuid.uuid4().hex
    storage_path = os.path.join(settings.uploads_dir, f"{ipa_id}.ipa")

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
    except HTTPException:
        if os.path.exists(storage_path):
            os.remove(storage_path)
        raise

    ipa = IPA(
        id=ipa_id,
        original_filename=file.filename,
        sha256=sha256.hexdigest(),
        size_bytes=size,
        storage_path=storage_path,
        status="pending",
    )
    db.add(ipa)
    db.flush()

    job = Job(ipa_id=ipa.id, phase="extract", status="queued")
    db.add(job)
    db.commit()

    task_id = enqueue_analyze_ipa(ipa.id, job.id, storage_path)
    job.celery_task_id = task_id
    db.commit()

    return ipa


@router.get("", response_model=list[IPAOut])
def list_ipas(app_name: str | None = None, bundle: str | None = None, version: str | None = None,
              since: datetime | None = None, status: str | None = None,
              limit: int | None = Query(None, ge=1, le=1000), db: Session = Depends(get_db)):
    ipas = db.query(IPA).order_by(IPA.uploaded_at.desc(), IPA.id.desc()).all()
    records = db.query(PlistRecord).filter(PlistRecord.kind == "info").all()
    by_id = {}
    for record in records:
        by_id.setdefault(record.ipa_id, []).append(record)
    results = []
    for ipa in ipas:
        row = _ipa_metadata(ipa, by_id.get(ipa.id, []), enrich=False)
        if matches_scan(row.model_dump(), app_name, bundle, version, since, status):
            row.sha256 = artifact_sha256(ipa)
            row.protection = protection_hints(ipa.storage_path, "ios")
            results.append(row)
            if limit is not None and len(results) >= limit:
                break
    return results


@router.get("/{ipa_id}", response_model=IPAOut)
def get_ipa(ipa_id: str, db: Session = Depends(get_db)):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")
    records = db.query(PlistRecord).filter_by(ipa_id=ipa.id, kind="info").all()
    return _ipa_metadata(ipa, records)


def _ipa_metadata(ipa, records, enrich=True):
    result = IPAOut.model_validate(ipa)
    if enrich:
        result.sha256 = artifact_sha256(ipa)
        result.protection = protection_hints(ipa.storage_path, "ios")
    parsed = primary_plist(records) or archive_info(ipa.storage_path)
    if isinstance(parsed, dict):
        for field, keys in {
            "app_name": ("CFBundleDisplayName", "CFBundleName"),
            "bundle_id": ("CFBundleIdentifier",),
            "version_name": ("CFBundleShortVersionString",),
            "build_number": ("CFBundleVersion",),
        }.items():
            value = next((parsed[key] for key in keys if parsed.get(key)), None)
            if isinstance(value, (str, int, float)):
                setattr(result, field, str(value))
    return result


@router.delete("/{ipa_id}", status_code=204)
def delete_ipa(ipa_id: str, db: Session = Depends(get_db)):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")

    delete_uploaded_scan(db, ipa, enqueue_cleanup_binary)
    return None


@router.post("/{ipa_id}/reanalyze", response_model=JobOut)
def reanalyze_ipa(ipa_id: str, db: Session = Depends(get_db)):
    """Re-runs extraction on an already-uploaded IPA, e.g. to pick up
    analysis that was added after it was first scanned. The scan stays
    readable with its old results until the new ones replace them."""
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")
    if not os.path.exists(ipa.storage_path):
        raise HTTPException(409, "The uploaded .ipa is no longer on disk; upload it again")

    job = Job(ipa_id=ipa.id, phase="extract", status="queued")
    db.add(job)
    db.commit()

    task_id = enqueue_analyze_ipa(ipa.id, job.id, ipa.storage_path)
    job.celery_task_id = task_id
    db.commit()

    return job


@router.get("/{ipa_id}/jobs", response_model=list[JobOut])
def list_jobs(ipa_id: str, db: Session = Depends(get_db)):
    return db.query(Job).filter(Job.ipa_id == ipa_id).all()


@router.get("/{ipa_id}/tree", response_model=list[FileTreeNodeOut])
def get_tree(ipa_id: str, db: Session = Depends(get_db)):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")

    nodes = db.query(FileTreeNode).filter(FileTreeNode.ipa_id == ipa_id).all()
    by_path: dict[str, FileTreeNodeOut] = {}
    for n in nodes:
        by_path[n.path] = FileTreeNodeOut(
            path=n.path,
            name=n.name,
            kind=n.kind,
            size_bytes=n.size_bytes,
            mime_guess=n.mime_guess,
            is_main_binary=n.is_main_binary,
            children=[],
        )

    roots: list[FileTreeNodeOut] = []
    for n in nodes:
        node_out = by_path[n.path]
        if n.parent_path and n.parent_path in by_path:
            by_path[n.parent_path].children.append(node_out)
        else:
            roots.append(node_out)

    def sort_children(node: FileTreeNodeOut):
        node.children.sort(key=lambda c: (c.kind != "dir", c.name.lower()))
        for c in node.children:
            sort_children(c)

    roots.sort(key=lambda c: (c.kind != "dir", c.name.lower()))
    for r in roots:
        sort_children(r)

    return roots


@router.get("/{ipa_id}/plists", response_model=list[PlistOut])
def get_plists(ipa_id: str, db: Session = Depends(get_db)):
    records = db.query(PlistRecord).filter(PlistRecord.ipa_id == ipa_id).all()
    return [
        PlistOut(kind=r.kind, node_path=r.node_path, parsed=json.loads(r.parsed_json))
        for r in records
    ]


@router.get("/{ipa_id}/classes", response_model=ObjCClassesResponse)
def get_classes(ipa_id: str, db: Session = Depends(get_db)):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")
    records = db.query(ObjCClass).filter(ObjCClass.ipa_id == ipa_id).order_by(ObjCClass.name).all()
    classes = [
        ObjCClassOut(
            name=r.name,
            superclass=r.superclass,
            superclass_resolved=r.superclass_resolved,
            **json.loads(r.data_json),
        )
        for r in records
    ]
    warnings = json.loads(ipa.objc_warnings_json) if ipa.objc_warnings_json else []
    return ObjCClassesResponse(classes=classes, warnings=warnings)


@router.get("/{ipa_id}/functions", response_model=list[FunctionOut])
def get_functions(ipa_id: str, db: Session = Depends(get_db)):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")
    return [FunctionOut(**f) for f in get_merged_functions(db, ipa_id)]


@router.post("/{ipa_id}/functions/flutter-names")
async def import_flutter_names(ipa_id: str, file: UploadFile = File(...), db: Session = Depends(get_db)):
    names = await read_flutter_names(file)
    rows = db.query(SymbolEntry.id, SymbolEntry.address).filter(
        SymbolEntry.ipa_id == ipa_id, SymbolEntry.source == "flutter"
    )
    updates = [
        {"id": row.id, "imported_name": names[row.address]}
        for row in rows if row.address in names
    ]
    if not updates:
        raise HTTPException(400, "No matching Flutter offsets. Use a dump.dart from this build.")
    db.bulk_update_mappings(SymbolEntry, updates)
    # Disassembly results embed function names in both directions of the call graph.
    db.query(DisasmResult).filter(DisasmResult.ipa_id == ipa_id).delete()
    db.commit()
    return {"matched": len(updates), "offsets": len(names)}


class DisasmRequest(BaseModel):
    address: int


@router.post("/{ipa_id}/disasm", response_model=DisasmRequestResult)
def request_disasm(ipa_id: str, body: DisasmRequest, db: Session = Depends(get_db)):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")

    cached = (
        db.query(DisasmResult)
        .filter(DisasmResult.ipa_id == ipa_id, DisasmResult.address == body.address)
        .first()
    )
    if cached:
        data = json.loads(cached.data_json)
        flutter = db.query(SymbolEntry.id).filter_by(
            ipa_id=ipa_id, address=body.address, source="flutter",
        ).first()
        if not flutter or "dart_error" in data:
            return DisasmRequestResult(cached=True, result=DisasmOut(**data))

    job = Job(ipa_id=ipa_id, phase="disasm", status="queued", context_address=body.address)
    db.add(job)
    db.commit()

    task_id = enqueue_disassemble_function(ipa_id, job.id, body.address)
    job.celery_task_id = task_id
    db.commit()

    return DisasmRequestResult(cached=False, job_id=job.id)


@router.get("/{ipa_id}/disasm/{address}", response_model=DisasmOut)
def get_disasm(ipa_id: str, address: int, db: Session = Depends(get_db)):
    cached = (
        db.query(DisasmResult)
        .filter(DisasmResult.ipa_id == ipa_id, DisasmResult.address == address)
        .first()
    )
    if not cached:
        raise HTTPException(404, "Not disassembled yet")
    return DisasmOut(**json.loads(cached.data_json))


@router.get("/{ipa_id}/file", response_model=FilePreviewOut)
def get_file_preview(ipa_id: str, path: str, db: Session = Depends(get_db)):
    ipa = db.get(IPA, ipa_id)
    if not ipa:
        raise HTTPException(404, "IPA not found")
    try:
        preview = read_member_preview(ipa.storage_path, path)
    except KeyError:
        raise HTTPException(404, "File not found in archive")
    except zipfile.BadZipFile:
        raise HTTPException(500, "Stored archive is corrupt")
    return preview


@router.get("/{ipa_id}/file/download")
def download_file(ipa_id: str, path: str, range_header: str | None = Header(None, alias="Range"),
                  db: Session = Depends(get_db)):
    artifact = db.get(IPA, ipa_id)
    if not artifact:
        raise HTTPException(404, "IPA not found")
    return download_member(artifact, path, range_header)


@router.get("/{ipa_id}/download")
def download_original(ipa_id: str, range_header: str | None = Header(None, alias="Range"),
                      db: Session = Depends(get_db)):
    artifact = db.get(IPA, ipa_id)
    if not artifact:
        raise HTTPException(404, "IPA not found")
    return download_archive(artifact, range_header)


@router.get("/{ipa_id}/archive-manifest")
def get_archive_manifest(ipa_id: str, cursor: int = Query(0, ge=0),
                         limit: int = Query(200, ge=1, le=1000), path: str | None = None,
                         glob: str | None = None, include_hashes: bool = False,
                         db: Session = Depends(get_db)):
    artifact = db.get(IPA, ipa_id)
    if not artifact:
        raise HTTPException(404, "IPA not found")
    return archive_manifest(artifact, cursor, limit, path, glob, include_hashes)
