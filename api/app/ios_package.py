"""Static iOS provisioning, plist and application transport-security inspection."""

import base64
import binascii
import hashlib
import plistlib
import subprocess
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from xml.parsers.expat import ExpatError

from fastapi import HTTPException

from .package_redaction import mask_text, sensitive_key

MAX_PLIST = 16 * 1024 * 1024
MAX_TOTAL_PLIST = 128 * 1024 * 1024


def _read(archive, path):
    try:
        info = archive.getinfo(path)
    except KeyError:
        raise HTTPException(404, "Archive member not found")
    if info.is_dir() or info.file_size > MAX_PLIST:
        raise HTTPException(422, "Plist/profile exceeds the inspection size limit")
    return archive.read(info)


def _plist(archive, path):
    try:
        return plistlib.loads(_read(archive, path))
    except (plistlib.InvalidFileException, ValueError, TypeError, ExpatError, OverflowError) as exc:
        raise HTTPException(422, f"Invalid plist: {exc}")


def _iso(value):
    if isinstance(value, datetime):
        return value.replace(tzinfo=value.tzinfo or timezone.utc).isoformat()
    return value


def _decode_defines(value):
    if isinstance(value, str):
        entries = value.split(",")
    elif isinstance(value, list):
        entries = value
    else:
        return []
    result = []
    for encoded in entries[:5000]:
        if not isinstance(encoded, str) or not encoded:
            continue
        try:
            decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            result.append({"decode_error": "Invalid Base64 Dart define"})
            continue
        key, separator, literal = decoded.partition("=")
        if separator:
            masked = mask_text(literal, key)
            result.append({"key": key, "value": masked, "masked": masked != literal})
        else:
            result.append({"value": mask_text(decoded), "masked": mask_text(decoded) != decoded})
    return result


def json_value(value, key="", depth=0):
    if depth > 32:
        return {"truncated": True}
    if key.casefold().replace("_", "") == "dartdefines":
        return {"encoding": "base64_dart_defines", "entries": _decode_defines(value)}
    if sensitive_key(key) and value and isinstance(value, (str, bytes)):
        return "[redacted]"
    if isinstance(value, bytes):
        result = {"type": "data", "size_bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}
        if len(value) <= 4096:
            result["base64"] = base64.b64encode(value).decode("ascii")
        else:
            result["truncated"] = True
        return result
    if isinstance(value, datetime):
        return _iso(value)
    if isinstance(value, plistlib.UID):
        return value.data
    if isinstance(value, dict):
        result = {str(name): json_value(item, str(name), depth + 1) for name, item in list(value.items())[:500]}
        if len(value) > 500:
            result["_truncated"] = True
        return result
    if isinstance(value, (list, tuple)):
        result = [json_value(item, key, depth + 1) for item in value[:500]]
        if len(value) > 500:
            result.append({"truncated": True})
        return result
    if isinstance(value, str):
        masked = mask_text(value, key)
        return masked if len(masked) <= 16384 else masked[:16384] + "…"
    return value


def _main_info(archive):
    candidates = [name for name in archive.namelist()
                  if name.startswith("Payload/") and name.endswith(".app/Info.plist") and name.count("/") == 2]
    if not candidates:
        raise HTTPException(404, "Main application Info.plist not found")
    return sorted(set(candidates))[0]


def provisioning_profile(archive, path=None):
    profiles = sorted(set(name for name in archive.namelist() if name.endswith("/embedded.mobileprovision")))
    if not profiles:
        raise HTTPException(404, "No embedded provisioning profile in the IPA")
    if path is None:
        path = min(profiles, key=lambda name: (name.count("/"), name))
    if path not in profiles:
        raise HTTPException(404, "Provisioning profile not found")
    data = _read(archive, path)
    try:
        result = subprocess.run(["openssl", "cms", "-verify", "-inform", "DER", "-noverify", "-binary"],
                                input=data, capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise HTTPException(503, "CMS decoder is unavailable") from exc
    if result.returncode:
        raise HTTPException(422, detail={"code": "CMS_VERIFICATION_FAILED",
                                         "message": "Provisioning profile CMS signature or content could not be verified"})
    try:
        profile = plistlib.loads(result.stdout)
    except (ValueError, plistlib.InvalidFileException, ExpatError, OverflowError) as exc:
        raise HTTPException(422, "Provisioning profile contains an invalid plist") from exc
    if not isinstance(profile, dict):
        raise HTTPException(422, "Provisioning profile is not a plist dictionary")
    entitlements = profile.get("Entitlements") or {}
    teams = profile.get("TeamIdentifier") or []
    if not isinstance(entitlements, dict) or not isinstance(teams, list):
        raise HTTPException(422, "Invalid provisioning profile entitlement or team metadata")
    return {
        "path": path, "available_profiles": profiles, "name": profile.get("Name"),
        "uuid": profile.get("UUID"), "app_id": entitlements.get("application-identifier"),
        "team_id": teams[0] if teams else entitlements.get("com.apple.developer.team-identifier"),
        "team_ids": teams, "team_name": profile.get("TeamName"),
        "creation_date": _iso(profile.get("CreationDate")), "expiration_date": _iso(profile.get("ExpirationDate")),
        "platforms": profile.get("Platform", []), "get_task_allow": entitlements.get("get-task-allow"),
        "beta_reports_active": entitlements.get("beta-reports-active"),
        "provisions_all_devices": profile.get("ProvisionsAllDevices", False),
        "provisioned_device_count": len(profile.get("ProvisionedDevices") or []),
        "developer_certificate_count": len(profile.get("DeveloperCertificates") or []),
        "developer_certificate_sha256s": sorted({hashlib.sha256(cert).hexdigest()
                                                 for cert in profile.get("DeveloperCertificates") or []
                                                 if isinstance(cert, bytes)}),
        "entitlements": json_value(entitlements),
        "cms_signature_verified": True, "trust_chain_verified": None,
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _walk(value, prefix=(), depth=0):
    if depth > 32:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            path = (*prefix, str(key))
            yield str(key), path, item
            yield from _walk(item, path, depth + 1)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk(item, (*prefix, str(index)), depth + 1)


def search_plists(archive, keys, path_glob, offset, limit):
    desired = {key.casefold() for key in keys or []}
    total = scanned = total_bytes = 0
    skipped = []
    results = []
    for info in sorted(archive.infolist(), key=lambda entry: entry.filename):
        if info.is_dir() or not info.filename.lower().endswith(".plist") or (path_glob and not fnmatchcase(info.filename, path_glob)):
            continue
        if info.file_size > MAX_PLIST or total_bytes + info.file_size > MAX_TOTAL_PLIST:
            skipped.append({"path": info.filename, "reason": "size limit"})
            continue
        total_bytes += info.file_size
        try:
            value = plistlib.loads(archive.read(info))
        except (ValueError, TypeError, plistlib.InvalidFileException, ExpatError, OverflowError):
            skipped.append({"path": info.filename, "reason": "invalid plist"})
            continue
        scanned += 1
        if not desired and isinstance(value, dict):
            entries = ((str(key), (str(key),), item) for key, item in value.items())
        else:
            entries = _walk(value)
        for key, parts, item in entries:
            key_path = ".".join(parts)
            if desired and key.casefold() not in desired and key_path.casefold() not in desired:
                continue
            if offset <= total < offset + limit:
                results.append({"path": info.filename, "key": key, "key_path": key_path, "value": json_value(item, key)})
            total += 1
    end = offset + len(results)
    return {"results": results, "total_matches": total, "returned_count": len(results),
            "next_offset": end if end < total else None, "truncated": end < total or bool(skipped),
            "scanned_plists": scanned, "skipped_count": len(skipped), "skipped": skipped[:100]}


def decode_plist_value(archive, path, key, encoding="auto"):
    value = _plist(archive, path)
    # Exact top-level key first, with dotted paths or JSON pointer for nested keys.
    if isinstance(value, dict) and key in value:
        value = value[key]
        leaf = key
    else:
        parts = [part.replace("~1", "/").replace("~0", "~") for part in key[1:].split("/")] if key.startswith("/") else key.split(".")
        try:
            for part in parts:
                value = value[int(part)] if isinstance(value, list) else value[part]
        except (IndexError, KeyError, TypeError, ValueError):
            raise HTTPException(404, "Plist key not found")
        leaf = parts[-1]
    if leaf.casefold().replace("_", "") == "dartdefines" or encoding == "dart_defines":
        return {"path": path, "key": key, "encoding": "base64_dart_defines", "entries": _decode_defines(value)}
    if encoding == "base64":
        try:
            raw = base64.b64decode(value, validate=True) if isinstance(value, str) else value
            if not isinstance(raw, bytes):
                raise TypeError
        except (ValueError, TypeError, binascii.Error):
            raise HTTPException(422, "Plist value is not valid Base64 data")
        try:
            decoded = raw.decode("utf-8")
            return {"path": path, "key": key, "encoding": "base64_utf8", "value": json_value(decoded, leaf)}
        except UnicodeDecodeError:
            return {"path": path, "key": key, "encoding": "binary_data", "value": json_value(raw, leaf)}
    return {"path": path, "key": key, "encoding": "plist", "value": json_value(value, leaf)}


def package_security(archive):
    path = _main_info(archive)
    info = _plist(archive, path)
    if not isinstance(info, dict):
        raise HTTPException(422, "Info.plist is not a dictionary")
    ats = info.get("NSAppTransportSecurity", {})
    if not isinstance(ats, dict):
        ats = {}
    firebase = []
    for member in archive.namelist():
        if member.endswith("/GoogleService-Info.plist"):
            try:
                config = _plist(archive, member)
            except HTTPException:
                continue
            if isinstance(config, dict):
                firebase.append({"path": member, "fields": json_value(config)})
    result = {"info_plist": path, "bundle_id": info.get("CFBundleIdentifier"),
              "version": info.get("CFBundleShortVersionString"), "build_number": info.get("CFBundleVersion"),
              "app_transport_security": {"declared": "NSAppTransportSecurity" in info,
                                         "allows_arbitrary_loads": ats.get("NSAllowsArbitraryLoads"),
                                         "configuration": json_value(ats)},
              "firebase_configs": firebase}
    if "DartDefines" in info:
        result["dart_defines"] = _decode_defines(info["DartDefines"])
    return result
