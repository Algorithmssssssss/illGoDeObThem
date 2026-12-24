"""Static cross-platform comparison and protection fingerprinting."""

import plistlib
import re
import zipfile
from pathlib import PurePosixPath

from .apple_debug_symbols import MAX_SYMBOL_FILE
from .code_signature import inspect_slice_signature
from .debug_symbols import inspect as inspect_symbols, inventory as debug_inventory
from .flutter_metadata import inspect_flutter
from .ios_package import provisioning_profile
from .macho import FAT_MAGICS, THIN_MAGICS, read_macho, resolve_member
from .native_debug_symbols import NativeDebug
from .package_redaction import mask_text
from .scan_catalog import archive_protection_hints
from .security_inventory import scan_archive

MAX_SYMBOLS = 250_000
MAX_SYMBOL_BYTES = 512 * 1024 * 1024
MAX_PLIST_BYTES = 64 * 1024 * 1024


def resource_names(archive):
    paths = [entry.filename for entry in archive.infolist() if not entry.is_dir()
             and re.search(r"(?:^|/)res/[^/]+(?:/[^/]+)?$", entry.filename)]
    direct = [path for path in paths if re.search(r"(?:^|/)res/[^/]+$", path)]
    short = [path for path in direct if re.fullmatch(r"[A-Za-z0-9_-]{1,4}", PurePosixPath(path).stem)]
    # Flattened short resource paths are a naming heuristic. A few short
    # paths alone are insufficient to infer resource obfuscation.
    likely = len(short) >= 10 and len(short) / max(1, len(paths)) >= 0.25
    return {"likely": likely, "resource_file_count": len(paths), "flattened_path_count": len(direct),
            "short_flattened_path_count": len(short), "examples": short[:30],
            "method": "short flattened archive resource paths"}


def ios_signing(archive):
    info, _ = resolve_member(archive, None)
    signatures = []
    with archive.open(info) as stream:
        for image in read_macho(stream, info.file_size):
            result = inspect_slice_signature(stream, image, 0, 0, False)
            entitlements = result.get("entitlements") or result.get("der_entitlements") or {}
            cms = result.get("cms") or {}
            signatures.append({"architecture": image["architecture"], "uuid": image["uuid"],
                               "identifier": result.get("identifier"), "team_id": result.get("team_id"),
                               "cdhash": result.get("cdhash"), "adhoc": result.get("adhoc"),
                               "signature_status": result.get("signature_status"),
                               "get_task_allow": entitlements.get("get-task-allow") if isinstance(entitlements, dict) else None,
                               "certificate_sha256s": sorted({row["certificate_sha256"] for row in cms.get("signing_identities", [])
                                                             if row.get("certificate_sha256")}),
                               "embedded_certificate_sha256s": sorted({row["sha256"] for row in cms.get("certificates", [])
                                                                      if row.get("sha256")}),
                               "signer_encoding_normalized": cms.get("signer_encoding_normalized", False),
                               "warnings": result.get("warnings", [])})
    profile = None
    if any(name.endswith("/embedded.mobileprovision") for name in archive.namelist()):
        try:
            decoded = provisioning_profile(archive)
            profile = {key: decoded.get(key) for key in (
                "app_id", "team_id", "expiration_date", "get_task_allow",
                "developer_certificate_sha256s", "cms_signature_verified",
            )}
        except Exception as exc:
            profile = {"error": f"Provisioning profile unavailable: {type(exc).__name__}"}
    return {"platform": "ios", "main_executable": info.filename, "verification": "metadata_only",
            "signatures": signatures, "provisioning_profile": profile,
            "certificate_sha256s": sorted({cert for row in signatures for cert in row["certificate_sha256s"]})}


def android_signing(signature):
    return {"platform": "android", "verified": signature.get("verified"), "schemes": signature.get("schemes"),
            "verification_supported": signature.get("verification_supported", True),
            "certificate_sha256s": sorted({item["cert_sha256"] for item in signature.get("signers", []) if item.get("cert_sha256")}),
            "public_key_sha256s": sorted({item["pubkey_sha256"] for item in signature.get("signers", []) if item.get("pubkey_sha256")}),
            "warnings": signature.get("warnings", [])}


def protection_profile(archive, platform, manifest=None):
    result = archive_protection_hints(archive, platform)
    result.update(platform=platform, dart_version=None, flutter_version=None, snapshot_variant=None,
                  snapshot_symbols=[], obfuscated=None, resource_obfuscation=None, fairplay_cryptid=[],
                  fairplay_encrypted=None, debuggable=None, warnings=[])
    if result["flutter_aot"]:
        try:
            flutter = inspect_flutter(archive, platform)
            for key in ("dart_version", "flutter_version", "snapshot_variant", "snapshot_symbols", "obfuscated"):
                result[key] = flutter.get(key, result[key])
            result["snapshot_symbol_status"] = ("recognized" if flutter["snapshot_variant"] != "unknown"
                                                else "expected_symbols_missing_or_renamed")
        except Exception as exc:
            result["warnings"].append(f"Flutter snapshot inspection unavailable: {type(exc).__name__}")
    if platform == "android":
        result["resource_obfuscation"] = resource_names(archive)
        result["debuggable"] = (manifest or {}).get("summary", {}).get("debuggable")
        if manifest is None:
            result["warnings"].append("Android manifest security flags unavailable")
    else:
        for entry in archive.infolist():
            if entry.is_dir() or entry.file_size < 4 or not entry.filename.startswith("Payload/"):
                continue
            try:
                with archive.open(entry) as stream:
                    magic = stream.read(4)
                    if magic not in THIN_MAGICS and magic not in FAT_MAGICS:
                        continue
                    images = read_macho(stream, entry.file_size)
                    for image in images:
                        result["fairplay_cryptid"].append({
                            "member": entry.filename, "architecture": image["architecture"],
                            "cryptid": image.get("cryptid"), "encryption_command_present": image.get("encryption_command_present"),
                        })
            except (ValueError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
                if len(result["warnings"]) < 30:
                    result["warnings"].append(f"Mach-O inspection unavailable for {entry.filename}: {type(exc).__name__}")
        result["fairplay_encrypted"] = (any(row["cryptid"] not in (None, 0) for row in result["fairplay_cryptid"])
                                        if result["fairplay_cryptid"] else None)
        try:
            signing = ios_signing(archive)
            result["get_task_allow"] = next((row["get_task_allow"] for row in signing["signatures"]
                                               if row["get_task_allow"] is not None), None)
            result["debuggable"] = result["get_task_allow"]
        except Exception as exc:
            result["warnings"].append(f"iOS signing entitlement unavailable: {type(exc).__name__}")
    result["protection_indicators"] = [name for name, detected in (
        ("projprt", result["projprt"]), ("toolchecker", result["libtoolchecker"]),
        ("fairplay", result["fairplay_encrypted"]),
        ("resource_name_obfuscation_candidate", (result["resource_obfuscation"] or {}).get("likely")),
        ("dart_obfuscation", result["obfuscated"]),
    ) if detected]
    return result


def _content_inventory(archive, mode, path_glob, include_entropy):
    result = scan_archive(archive, mode, path_glob=path_glob, include_entropy=include_entropy)
    coverage = {**result["coverage"], "incomplete": result["incomplete"]}
    return result["results"], coverage


def _endpoint_maps(rows):
    urls, hosts, routes = {}, {}, {}
    for row in rows:
        locations = row["locations"][:3]
        if row["host"]:
            hosts.setdefault(row["host"], {"host": row["host"], "locations": locations})
        if row["kind"] == "url":
            key = (row["scheme"], row["host"], row["port"], row["path"])
            urls[key] = {name: row[name] for name in ("scheme", "host", "port", "path", "credentials_masked")}
            urls[key]["locations"] = locations
        elif row["kind"] == "relative_route":
            routes[row["path"]] = {"path": row["path"], "locations": locations}
    return {"urls": urls, "hosts": hosts, "relative_routes": routes}


def _secret_map(rows):
    return {row["finding_id"]: {key: row[key] for key in
            ("finding_id", "detector", "classification", "confidence", "masked_value", "hit_count")}
            | {"locations": row["locations"][:3]} for row in rows}


def _valid_symbol_name(name):
    return (isinstance(name, str) and 0 < len(name) <= 4096
            and not re.fullmatch(r"(?:sub_|FUN_|fcn\.)(?:0x)?[0-9a-fA-F]+", name))


def _symbol_inventory(archive, platform, indexed_names=()):
    names = {name for name in indexed_names if _valid_symbol_name(name)}
    entries, warnings = debug_inventory(archive, include_embedded=False)
    # Prioritize symbols for the Dart application before larger framework caches.
    entries.sort(key=lambda row: ("/App.framework/App" not in (row.get("original_binary_path") or ""), row["size_bytes"], row["path"]))
    paths = [row["path"] for row in entries]
    if platform == "ios":
        try:
            main, _ = resolve_member(archive, None)
            paths.append(main.filename)
        except ValueError:
            pass
        paths.extend(name for name in archive.namelist() if name.endswith("/App.framework/App"))
    else:
        paths.extend(entry.filename for entry in archive.infolist() if not entry.is_dir()
                     and re.search(r"(?:^|/)lib/[^/]+/[^/]+\.so$", entry.filename))
    scanned, skipped, scanned_bytes = [], [], 0
    limit_reached = False
    debug_paths = {row["path"] for row in entries}
    for path in dict.fromkeys(paths):
        info = archive.getinfo(path)
        if info.file_size > MAX_SYMBOL_FILE or scanned_bytes + info.file_size > MAX_SYMBOL_BYTES:
            skipped.append(path)
            continue
        if len(names) >= MAX_SYMBOLS:
            limit_reached = True
            break
        try:
            data = archive.read(info)
            scanned_bytes += len(data)
            if path in debug_paths:
                result = inspect_symbols(data, path)
                if not result["address_mapping_supported"]:
                    skipped.append(path)
                    continue
                records = result["functions"]
                warnings.extend(f"{path}: {warning}" for warning in result["warnings"][:3])
            else:
                reader = NativeDebug(data)
                records = (item for kind, item in reader.records() if kind == "function")
            for item in records:
                name = item.get("name")
                if not _valid_symbol_name(name):
                    continue
                names.add(name)
                if len(names) >= MAX_SYMBOLS:
                    limit_reached = True
                    break
            scanned.append(path)
            if path not in debug_paths:
                warnings.extend(f"{path}: {warning}" for warning in reader.warnings[:3])
        except Exception as exc:
            skipped.append(path)
            warnings.append(f"{path}: {type(exc).__name__}")
    coverage = {"mode": "named code symbols from available archive debug/native tables and existing function indexes",
                "scanned_members": len(scanned), "candidate_members": len(set(paths)), "scanned_bytes": scanned_bytes,
                "indexed_name_count": len(indexed_names), "skipped": skipped[:50], "warnings": warnings[:50],
                "incomplete": bool(skipped or warnings or limit_reached), "symbol_limit_reached": limit_reached}
    return names, coverage


def _plist_keys(archive):
    keys = set()
    skipped = []
    scanned = 0
    scanned_bytes = 0
    for entry in archive.infolist():
        if entry.is_dir() or not entry.filename.casefold().endswith(".plist"):
            continue
        if entry.file_size > 16 * 1024 * 1024 or scanned_bytes + entry.file_size > MAX_PLIST_BYTES:
            skipped.append(entry.filename)
            continue
        try:
            parsed = plistlib.loads(archive.read(entry))
            scanned_bytes += entry.file_size
            member = re.sub(r"^Payload/[^/]+\.app/", "", entry.filename)
            stack = [((), parsed)]
            count = 0
            while stack and count < 100_000:
                path, item = stack.pop()
                count += 1
                if len(path) > 32:
                    continue
                if isinstance(item, dict):
                    for name, value in item.items():
                        child = (*path, str(name))
                        keys.add((member, ".".join(child)))
                        stack.append((child, value))
                elif isinstance(item, list):
                    stack.extend(((*path, "[]"), value) for value in item)
            if stack:
                skipped.append(entry.filename)
            scanned += 1
        except Exception:
            skipped.append(entry.filename)
    return keys, {"scanned_members": scanned, "skipped": skipped[:50], "incomplete": bool(skipped)}


def _pin_map(inventory):
    if not inventory:
        return {}
    result = {}
    for row in inventory.get("domains", []):
        for pin in row["pins"]:
            key = (row["domain"], row["include_subdomains"], pin["algorithm"], pin["spki_sha"])
            result[key] = {"domain": row["domain"], "include_subdomains": row["include_subdomains"],
                           **pin, "expiration": row.get("expiration"), "source_path": row["source_path"]}
    return result


def _diff(a, b, limit, render=lambda value: value, coverage=None):
    # Sets contain identity keys. Dicts additionally retain bounded evidence
    # for the same key in the original archive.
    keys_a, keys_b = set(a), set(b)
    removed, added = keys_a - keys_b, keys_b - keys_a
    def visible(source, keys):
        return [render(source[key] if isinstance(source, dict) else key) for key in sorted(keys, key=str)[:limit]]
    return {"a_count": len(keys_a), "b_count": len(keys_b), "common_count": len(keys_a & keys_b),
            "removed_count": len(removed), "added_count": len(added),
            "removed": visible(a, removed), "added": visible(b, added),
            "truncated": len(removed) > limit or len(added) > limit, "coverage": coverage}


def _signing_diff(a, b, limit):
    result = {"a": a, "b": b}
    if a and b and "error" not in a and "error" not in b:
        result["certificates"] = _diff(set(a.get("certificate_sha256s", [])), set(b.get("certificate_sha256s", [])), limit)
        if a["platform"] == b["platform"]:
            fields = ("verified", "schemes", "public_key_sha256s") if a["platform"] == "android" else ("signatures", "provisioning_profile")
            result["changed_fields"] = [name for name in fields if a.get(name) != b.get(name)]
        else:
            result["comparison_basis"] = "platform-specific signing metadata"
    return result


def compare_archives(archive_a, archive_b, platform_a, platform_b, sections, limit,
                     path_glob_a=None, path_glob_b=None, include_entropy=False,
                     indexed_a=(), indexed_b=(), pins_a=None, pins_b=None, signing_a=None, signing_b=None):
    result = {}
    if set(sections) & {"endpoints", "secrets"}:
        for mode in ("endpoints", "secrets"):
            if mode not in sections:
                continue
            a, coverage_a = _content_inventory(archive_a, mode, path_glob_a, include_entropy)
            b, coverage_b = _content_inventory(archive_b, mode, path_glob_b, include_entropy)
            coverage = {"a": coverage_a, "b": coverage_b}
            if mode == "endpoints":
                maps_a, maps_b = _endpoint_maps(a), _endpoint_maps(b)
                result.update({key: _diff(maps_a[key], maps_b[key], limit, coverage=coverage) for key in maps_a})
            else:
                result["secrets"] = _diff(_secret_map(a), _secret_map(b), limit, coverage=coverage)
            del a, b
    if "symbols" in sections:
        a, coverage_a = _symbol_inventory(archive_a, platform_a, indexed_a)
        b, coverage_b = _symbol_inventory(archive_b, platform_b, indexed_b)
        result["symbols"] = _diff(a, b, limit, render=mask_text, coverage={"a": coverage_a, "b": coverage_b})
    if "plist_keys" in sections:
        a, coverage_a = _plist_keys(archive_a) if platform_a == "ios" else (set(), {"applicable": False})
        b, coverage_b = _plist_keys(archive_b) if platform_b == "ios" else (set(), {"applicable": False})
        result["plist_keys"] = _diff(a, b, limit, render=lambda key: {"member_path": mask_text(key[0]), "key": mask_text(key[1])},
                                     coverage={"a": coverage_a, "b": coverage_b})
        if platform_a != platform_b:
            entry = result["plist_keys"]
            # A platform-specific configuration inventory cannot establish
            # that an iOS key was removed from an Android build.
            entry.update(comparison_basis="iOS plist inventory", comparison_applicable=False,
                         added_count=None, removed_count=None, common_count=None,
                         a_keys=entry.pop("removed"), b_keys=entry.pop("added"))
    if "tls_pins" in sections:
        if pins_a is None or pins_b is None or "error" in pins_a or "error" in pins_b:
            result["tls_pins"] = {"a": pins_a, "b": pins_b, "comparison_unavailable": True}
        else:
            pin_map_a, pin_map_b = _pin_map(pins_a), _pin_map(pins_b)
            result["tls_pins"] = _diff(pin_map_a, pin_map_b, limit,
                                       coverage={"a": pins_a.get("coverage"), "b": pins_b.get("coverage"),
                                                 "warnings_a": pins_a.get("warnings"), "warnings_b": pins_b.get("warnings")})
            changed = [{"a": pin_map_a[key], "b": pin_map_b[key]} for key in sorted(set(pin_map_a) & set(pin_map_b))
                       if (pin_map_a[key].get("role"), pin_map_a[key].get("expiration")) !=
                          (pin_map_b[key].get("role"), pin_map_b[key].get("expiration"))]
            result["tls_pins"].update(metadata_changed_count=len(changed), metadata_changed=changed[:limit])
            def missing(left, right):
                return sorted({row["domain"] for row in left["domains"] if row["pins"] and not any(
                    other["pins"] and (row["domain"] == other["domain"] or
                    (other["include_subdomains"] and row["domain"].endswith("." + other["domain"])))
                    for other in right["domains"])})
            result["tls_pins"].update(missing_on_b=missing(pins_a, pins_b), missing_on_a=missing(pins_b, pins_a))
    if "signing" in sections:
        result["signing"] = _signing_diff(signing_a, signing_b, limit)
    return result
