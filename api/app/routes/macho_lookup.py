"""Find exact build UUIDs across uploaded IPA archives, caching inventory lazily."""

import json
import os
import uuid
import zipfile

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..db import get_db
from ..macho import MachOError, list_members
from ..models import IPA, PlistRecord

router = APIRouter(tags=["macho-lookup"])
INVENTORY_VERSION = 1


class LookupRequest(BaseModel):
    uuids: list[str] = Field(min_length=1, max_length=60)
    ipa_id: str | None = None


def _inventory(ipa):
    stat = os.stat(ipa.storage_path)
    marker = [stat.st_size, stat.st_mtime_ns]
    if ipa.macho_inventory_json:
        try:
            cached = json.loads(ipa.macho_inventory_json)
            if cached["version"] == INVENTORY_VERSION and cached["marker"] == marker:
                return cached["images"], cached["warnings"]
        except (ValueError, TypeError, KeyError):
            pass
    inventory = list_members(ipa.storage_path, "", 0, 2**31 - 1, False)
    images = []
    for item in inventory["results"]:
        for image in item["architectures"]:
            if image["uuid"]:
                images.append({"member": item["member"], "is_main_binary": item["is_main_binary"],
                               "uuid": image["uuid"], "architecture": image["architecture"],
                               "slice_offset": image["offset"], "image_base": image["image_base"],
                               "text_size": image["text_size"], "slice_size": image["size_bytes"],
                               "encryption_id": image["encryption_id"]})
    warnings = inventory["warnings"]
    ipa.macho_inventory_json = json.dumps({"version": INVENTORY_VERSION, "marker": marker, "images": images, "warnings": warnings}, separators=(",", ":"))
    return images, warnings


def _bundle_id(db, ipa_id):
    plist = db.query(PlistRecord).filter_by(ipa_id=ipa_id, kind="info").first()
    if plist:
        try:
            return json.loads(plist.parsed_json).get("CFBundleIdentifier")
        except (ValueError, AttributeError):
            pass
    return None


@router.post("/api/macho/lookup")
def lookup_macho_uuids(body: LookupRequest, db: Session = Depends(get_db)):
    try:
        keys = sorted({str(uuid.UUID(value)).upper() for value in body.uuids})
    except (ValueError, AttributeError) as exc:
        raise HTTPException(400, "Expected valid Mach-O build UUIDs") from exc
    if body.ipa_id:
        ipa = db.get(IPA, body.ipa_id)
        if not ipa:
            raise HTTPException(404, "IPA not found")
        scans = [ipa]
    else:
        scans = db.query(IPA).order_by(IPA.uploaded_at.desc()).all()
    matches = {key: [] for key in keys}
    warnings = []
    for ipa in scans:
        try:
            images, inventory_warnings = _inventory(ipa)
        except (OSError, zipfile.BadZipFile, MachOError, RuntimeError, NotImplementedError) as exc:
            warnings.append({"ipa_id": ipa.id, "filename": ipa.original_filename, "error": str(exc)})
            continue
        if inventory_warnings:
            warnings.append({"ipa_id": ipa.id, "filename": ipa.original_filename,
                             "error": f"Inventory has {len(inventory_warnings)} malformed or unsupported entries"})
        bundle = _bundle_id(db, ipa.id)
        for image in images:
            if image["uuid"] in matches:
                matches[image["uuid"]].append({**image, "ipa_id": ipa.id, "filename": ipa.original_filename, "bundle_id": bundle})
    db.commit()
    return {"matches": matches, "scans_examined": len(scans), "warnings": warnings}
