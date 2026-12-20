"""Read bounded evidence from a single saved scan for Agentic Analysis."""

import json
from typing import Literal

from fastapi import HTTPException

from .db import SessionLocal
from .models import APK, IPA, ApkFileTreeNode, DexClass, FileTreeNode, ManifestRecord, ObjCClass, PlistRecord
from .routes.webdeob import capture_report

Platform = Literal["android", "ios", "web"]
SECTIONS = {
    "android": ("manifest", "classes", "files"),
    "ios": ("bundle_settings", "classes", "files"),
    "web": ("static", "runtime", "environment"),
}
PAGE_SIZE = 25


def scan_overview(platform: Platform, scan_id: str) -> dict:
    with SessionLocal() as db:
        if platform == "web":
            return capture_report(scan_id, section="overview", limit=PAGE_SIZE, offset=0, db=db)
        row = db.get(APK if platform == "android" else IPA, scan_id)
        if row is None:
            raise HTTPException(404, "Scan not found.")
        if row.status != "ready":
            raise HTTPException(409, "Wait for the scan to finish before analyzing it.")
        info = {"filename": row.original_filename, "size_bytes": row.size_bytes, "scan_type": platform}
        if platform == "android":
            info.update(package=row.package_name, app_name=row.app_name, version=row.version_name,
                        min_sdk=row.min_sdk_version, target_sdk=row.target_sdk_version)
        return info


def _android_manifest(db, scan_id: str, offset: int) -> dict:
    record = db.query(ManifestRecord).filter_by(apk_id=scan_id).first()
    if record is None:
        return {"manifest_saved": False}
    manifest = json.loads(record.parsed_json)
    result = {key: manifest[key] for key in ("package", "main_activity", "is_signed", "is_multidex") if key in manifest}
    next_offset = offset + PAGE_SIZE
    more_items = False
    for key in ("permissions", "activities", "services", "receivers", "providers", "features", "libraries"):
        if isinstance(items := manifest.get(key), list):
            result[key] = {"items": items[offset:next_offset], "total": len(items)}
            more_items |= len(items) > next_offset
    result["next_offset"] = next_offset if more_items else None
    return result


def _ios_bundle_settings(db, scan_id: str, offset: int) -> dict:
    rows = db.query(PlistRecord).filter(
        PlistRecord.ipa_id == scan_id, PlistRecord.kind.in_(("info", "entitlements")),
    ).order_by(PlistRecord.node_path, PlistRecord.id).offset(offset).limit(PAGE_SIZE + 1).all()
    results = []
    for row in rows[:PAGE_SIZE]:
        values = json.loads(row.parsed_json)
        if not isinstance(values, dict):
            continue
        if row.kind == "entitlements":
            settings = {"entitlement_names": sorted(values)[:PAGE_SIZE], "total": len(values)}
        else:
            settings = {key: values[key] for key in (
                "CFBundleIdentifier", "CFBundleShortVersionString", "CFBundleVersion", "MinimumOSVersion",
            ) if isinstance(values.get(key), (str, int))}
            settings["usage_description_keys"] = sorted(key for key in values if key.endswith("UsageDescription"))[:PAGE_SIZE]
            if isinstance(ats := values.get("NSAppTransportSecurity"), dict):
                settings["NSAppTransportSecurity"] = {key: value for key, value in ats.items() if isinstance(value, bool)}
                if isinstance(domains := ats.get("NSExceptionDomains"), dict):
                    settings["transport_exception_domain_count"] = len(domains)
        results.append({"file": row.node_path, "kind": row.kind, "settings": settings})
    return {"items": results, "next_offset": offset + PAGE_SIZE if len(rows) > PAGE_SIZE else None}


def read_evidence(platform: Platform, scan_id: str, section: str, offset: int) -> dict:
    with SessionLocal() as db:
        if platform == "web":
            return capture_report(scan_id, section=section, limit=PAGE_SIZE, offset=offset, db=db)
        if section == "manifest":
            return _android_manifest(db, scan_id, offset)
        if section == "bundle_settings":
            return _ios_bundle_settings(db, scan_id, offset)

        if section == "classes":
            model = DexClass if platform == "android" else ObjCClass
            fields = (model.name, model.superclass)
        else:
            model = ApkFileTreeNode if platform == "android" else FileTreeNode
            fields = (model.path, model.kind, model.size_bytes)
        owner = model.apk_id if platform == "android" else model.ipa_id
        rows = db.query(*fields).filter(owner == scan_id).order_by(fields[0], model.id).offset(offset).limit(PAGE_SIZE + 1).all()
        return {
            "items": [row._asdict() for row in rows[:PAGE_SIZE]],
            "next_offset": offset + PAGE_SIZE if len(rows) > PAGE_SIZE else None,
        }
