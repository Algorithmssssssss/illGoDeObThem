"""Read-only security inventories and explicit restricted register exports."""

import csv
import io
import json
import os
import threading
import zipfile
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..db import get_db
from ..models import APK, IPA
from ..security_inventory import android_pins, ios_pins, scan_archive
from .package_security import _job

router = APIRouter(prefix="/api/{collection}/{scan_id}", tags=["security-inventory"])
Collection = Literal["ipas", "apks"]
_SLOTS = threading.BoundedSemaphore(2)


def _artifact(collection, scan_id, db):
    artifact = db.get(IPA if collection == "ipas" else APK, scan_id)
    if not artifact:
        raise HTTPException(404, "Scan not found")
    if not os.path.isfile(artifact.storage_path):
        raise HTTPException(409, "Original uploaded archive is no longer on disk")
    return artifact


def _scan(collection, scan_id, db, mode, path_glob, include_identifiers=True, include_entropy=True):
    artifact = _artifact(collection, scan_id, db)
    if not _SLOTS.acquire(blocking=False):
        raise HTTPException(429, "Security inventory is busy; retry shortly")
    try:
        with zipfile.ZipFile(artifact.storage_path) as archive:
            return scan_archive(archive, mode, path_glob, include_identifiers, include_entropy)
    except (OSError, zipfile.BadZipFile):
        raise HTTPException(422, "Stored archive could not be opened")
    finally:
        _SLOTS.release()


def _page(result, rows, offset, limit):
    page = rows[offset:offset + limit]
    end = offset + len(page)
    result.update(results=page, total_matches=len(rows), returned_count=len(page),
                  next_offset=end if end < len(rows) else None, truncated=result["incomplete"] or end < len(rows))
    return result


@router.get("/scan-secrets")
def scan_secrets(collection: Collection, scan_id: str, path_glob: str | None = None,
                 include_identifiers: bool = True, include_entropy: bool = True,
                 classification: str | None = None, offset: int = Query(0, ge=0),
                 limit: int = Query(100, ge=1, le=300), db: Session = Depends(get_db)):
    result = _scan(collection, scan_id, db, "secrets", path_glob, include_identifiers, include_entropy)
    rows = [{key: value for key, value in row.items() if key != "full_value"} for row in result["results"]
            if classification is None or row["classification"] == classification]
    return _page(result, rows, offset, limit)


@router.get("/inventory-endpoints")
def inventory_endpoints(collection: Collection, scan_id: str, path_glob: str | None = None,
                        query: str = Query("", max_length=512), offset: int = Query(0, ge=0),
                        limit: int = Query(100, ge=1, le=300), db: Session = Depends(get_db)):
    result = _scan(collection, scan_id, db, "endpoints", path_glob)
    rows = result["results"]
    hosts = sorted({row["host"] for row in rows if row["host"] and query.casefold() in row["host"].casefold()})
    rows = [row for row in rows if query.casefold() in ((row["host"] or "") + row["path"]).casefold()]
    result["host_count"] = len(hosts)
    result["hosts"] = hosts[:500]
    result["hosts_truncated"] = len(hosts) > 500
    return _page(result, rows, offset, limit)


def _csv_cell(value):
    # CSV spreadsheets can interpret a string beginning with a formula
    # character as executable input. The JSON register preserves exact bytes.
    value = "" if value is None else str(value)
    return "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value


@router.post("/export-secret-register")
def export_secret_register(collection: Collection, scan_id: str, format: Literal["json", "csv"] = "json",
                           path_glob: str | None = None, include_identifiers: bool = True,
                           include_entropy: bool = True, db: Session = Depends(get_db)):
    result = _scan(collection, scan_id, db, "secrets", path_glob, include_identifiers, include_entropy)
    headers = {"Cache-Control": "no-store", "X-Restricted-Register": "true",
               "X-Finding-Count": str(result["total_matches"]), "X-Inventory-Incomplete": str(result["incomplete"]).lower(),
               "Content-Disposition": f'attachment; filename="restricted-secret-register.{format}"'}
    if format == "json":
        return Response(json.dumps(result, ensure_ascii=False), media_type="application/json", headers=headers)
    output = io.StringIO(newline="")
    columns = ["finding_id", "classification", "confidence", "detector", "masked_value", "full_value",
               "member_path", "offset", "encoding", "field", "hit_count"]
    writer = csv.DictWriter(output, fieldnames=columns)
    writer.writeheader()
    rows = [row for row in result["results"] if row["classification"] in ("secret", "restricted_api_key", "config_candidate")]
    headers["X-Finding-Count"] = str(len(rows))
    for row in rows:
        location = row["locations"][0] if row["locations"] else {}
        writer.writerow({name: _csv_cell(({**row, **location}).get(name)) for name in columns})
    return Response(output.getvalue(), media_type="text/csv", headers=headers)


@router.post("/inventory-tls-pins")
def inventory_tls_pins(collection: Collection, scan_id: str, db: Session = Depends(get_db)):
    artifact = _artifact(collection, scan_id, db)
    if collection == "ipas":
        with zipfile.ZipFile(artifact.storage_path) as archive:
            return {"status": "done", "result": ios_pins(archive)}
    state = _job(artifact, "manifest", "base", False, db)
    if state["status"] != "done":
        return state
    reference = state["result"].get("resource_references", {}).get("networkSecurityConfig")
    paths = sorted({item["path"] for item in (reference or {}).get("resolved", []) if item.get("path")})
    configs = []
    for path in paths:
        state = _job(artifact, "resource_xml", path, False, db)
        if state["status"] != "done":
            return state
        configs.append(state["result"])
    return {"status": "done", "result": android_pins(configs, (reference or {}).get("reference"))}
