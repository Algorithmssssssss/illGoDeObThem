"""Decode Android package security metadata without executing app code."""

import json
import re
import subprocess
import zipfile

from androguard.core.axml import ARSCParser, AXMLPrinter
from lxml import etree

from .bundle import BUNDLETOOL_JAR

ANDROID = "{http://schemas.android.com/apk/res/android}"
MAX_XML = 16 * 1024 * 1024
MAX_TABLE = 128 * 1024 * 1024
MAX_RESOURCES = 100_000
MAX_RESOURCE_VALUES_BYTES = 32 * 1024 * 1024
COMPONENTS = {"activity", "activity-alias", "service", "receiver", "provider"}


def _read(archive, path, limit):
    info = archive.getinfo(path)
    if info.is_dir() or info.file_size > limit:
        raise ValueError("Archive member is not a supported file or exceeds the inspection size limit")
    return archive.read(info)


def _xml(data, proto=False):
    if data.lstrip().startswith((b"<", b"\xef\xbb\xbf<")):
        root = etree.fromstring(data, parser=etree.XMLParser(resolve_entities=False, no_network=True))
        if root.getroottree().docinfo.doctype:
            raise ValueError("DTD declarations are unsupported in Android resource XML")
        return root
    if proto:
        from .bundle_resources import decode_proto_xml
        return decode_proto_xml(data)
    printer = AXMLPrinter(data)
    root = printer.get_xml_obj()
    if not printer.is_valid() or root is None:
        raise ValueError("Invalid Android binary XML")
    return root


def _serialized(root):
    return etree.tostring(root, encoding="unicode", pretty_print=True)


def _boolean(value):
    if value is None:
        return None
    return {"true": True, "false": False, "1": True, "0": False}.get(value.lower())


def _attributes(element):
    if element is None:
        return {}
    return {etree.QName(key).localname: value for key, value in element.attrib.items()}


def _tree(element, depth=0):
    if depth > 128:
        raise ValueError("Android XML nesting exceeds the inspection limit")
    return {"tag": etree.QName(element).localname, "attributes": dict(element.attrib),
            "text": element.text if element.text and element.text.strip() else None,
            "children": [_tree(child, depth + 1) for child in element if isinstance(child.tag, str)]}


def _resource_id(parser, value):
    if not value or not value.startswith("@"):
        return None
    numeric = value[1:].removeprefix("0x")
    if re.fullmatch(r"[0-9a-fA-F]{8}", numeric):
        return int(numeric, 16)
    name = value[1:].split(":", 1)[-1]
    if "/" in name:
        kind, key = name.split("/", 1)
        for package in parser.get_packages_names():
            resource_id = parser.get_res_id_by_key(package, kind, key)
            if resource_id:
                return resource_id
    return None


def _resolved(parser, rid, archive_names):
    result = []
    try:
        configs = parser.get_resolved_res_configs(rid)
    except (ValueError, KeyError, IndexError, RecursionError, AttributeError, TypeError):
        return [], True
    for config, value in configs[:32]:
        # Complex arrays/styles can be nested. Preserve their value representation,
        # with a per-configuration size cap to keep the catalog bounded.
        if not isinstance(value, (str, int, bool, float, type(None))):
            value = str(value)
        if isinstance(value, str) and len(value) > 8192:
            value = value[:8192] + "…"
        row = {"configuration": config.get_qualifier(), "value": value}
        if isinstance(value, str) and value in archive_names:
            row["path"] = value
        result.append(row)
    return result, len(configs) > len(result)


def _arsc(archive):
    return ARSCParser(_read(archive, "resources.arsc", MAX_TABLE))


def _resolve_ref(archive, parser, ref):
    if not parser:
        return {"reference": ref, "resolved": []}
    rid = _resource_id(parser, ref)
    if rid is None:
        return {"reference": ref, "resolved": []}
    values, truncated = _resolved(parser, rid, set(archive.namelist()))
    return {"reference": ref, "resource_id": f"0x{rid:08x}",
            "resource_name": parser.get_resource_xml_name(rid), "resolved": values,
            "truncated": truncated}


def _manifest_root(path, archive, module="base"):
    if path.lower().endswith(".aab"):
        result = subprocess.run(["java", "-jar", BUNDLETOOL_JAR, "dump", "manifest",
                                 f"--bundle={path}", f"--module={module}"],
                                capture_output=True, timeout=90)
        if result.returncode:
            raise ValueError("bundletool could not decode the selected module manifest")
        return _xml(result.stdout), f"{module}/manifest/AndroidManifest.xml"
    if module != "base":
        raise ValueError("APK archives have a single manifest; module selection is for AABs")
    return _xml(_read(archive, "AndroidManifest.xml", MAX_XML)), "AndroidManifest.xml"


def manifest(path, module="base"):
    with zipfile.ZipFile(path) as archive:
        root, member = _manifest_root(path, archive, module)
        app = root.find("application")
        sdk = root.find("uses-sdk")
        package = root.get("package", "")
        app_attrs = _attributes(app)
        sdk_attrs = _attributes(sdk)
        parser = None
        warnings = []
        if "resources.arsc" in archive.namelist():
            try:
                parser = _arsc(archive)
            except Exception as exc:
                warnings.append(f"Resource table could not be decoded: {type(exc).__name__}")
        references = {}
        for key in ("networkSecurityConfig", "fullBackupContent", "dataExtractionRules"):
            value = app_attrs.get(key)
            if value:
                references[key] = _resolve_ref(archive, parser, value)
        target = sdk_attrs.get("targetSdkVersion") or sdk_attrs.get("minSdkVersion") or "1"
        target = int(target) if target.isdecimal() else None
        if path.lower().endswith(".aab") and references:
            from .bundle_resources import bundle_resource_catalog
            catalog = bundle_resource_catalog(archive)["resources"]
            for key, details in references.items():
                reference = details["reference"]
                token = reference.lstrip("@").removeprefix("0x").casefold()
                for row in catalog:
                    if token in (row["resource_id"][2:].casefold(),
                                 f"{row['type']}/{row['name']}".casefold(),
                                 f"{row['package']}:{row['type']}/{row['name']}".casefold()):
                        details.update(resource_id=row["resource_id"], resource_name=f"@{row['package']}:{row['type']}/{row['name']}",
                                       resolved=row["values"], truncated=row["values_truncated"])
                        break
        components = []
        if app is not None:
            for child in app:
                if not isinstance(child.tag, str) or child.tag not in COMPONENTS:
                    continue
                attrs = _attributes(child)
                name = attrs.get("name")
                qualified = package + name if name and name.startswith(".") else (
                    package + "." + name if name and "." not in name else name)
                filters = [{"actions": [item.get(ANDROID + "name") for item in intent.findall("action")],
                            "categories": [item.get(ANDROID + "name") for item in intent.findall("category")],
                            "data": [_attributes(item) for item in intent.findall("data")],
                            "attributes": _attributes(intent)} for intent in child.findall("intent-filter")]
                exported = _boolean(attrs.get("exported"))
                if "exported" not in attrs:
                    if child.tag == "provider":
                        exported = target < 17 if target is not None else None
                    elif filters and (target is None or target >= 31):
                        exported = None
                    else:
                        exported = bool(filters)
                components.append({
                    "type": child.tag, "name": qualified, "exported": exported,
                    "exported_declared": attrs.get("exported"), "permission_declared": attrs.get("permission"),
                    "permission": attrs.get("permission", app_attrs.get("permission")) if child.tag != "activity-alias" else attrs.get("permission"),
                    "read_permission": attrs.get("readPermission"), "write_permission": attrs.get("writePermission"),
                    "enabled": _boolean(attrs.get("enabled")), "attributes": attrs, "intent_filters": filters,
                    "meta_data": [_attributes(item) for item in child.findall("meta-data")],
                })
        split_name = root.get("split")
        split_types = []
        for key in ("splitTypes", "requiredSplitTypes"):
            value = root.get(ANDROID + key) or root.get(key) or app_attrs.get(key)
            if value:
                split_types.extend(value.split(","))
        split_types = sorted(set(item.strip() for item in split_types if item.strip()))
        summary = {
            "is_split": bool(split_name), "split_name": split_name, "split_types": split_types,
            "uses_cleartext": (_boolean(app_attrs["usesCleartextTraffic"]) if "usesCleartextTraffic" in app_attrs
                               else target < 28 if target is not None else None),
            "allow_backup": _boolean(app_attrs["allowBackup"]) if "allowBackup" in app_attrs else True,
            "debuggable": _boolean(app_attrs["debuggable"]) if "debuggable" in app_attrs else False,
            "network_security_config": app_attrs.get("networkSecurityConfig"),
            "full_backup_content": app_attrs.get("fullBackupContent"),
            "data_extraction_rules": app_attrs.get("dataExtractionRules"),
        }
        return {"path": member, "package": package, "xml": _serialized(root), "tree": _tree(root),
                "manifest_attributes": _attributes(root), "application": app_attrs, "uses_sdk": sdk_attrs,
                "summary": summary, "resource_references": references,
                "declared_security_flags": {key: app_attrs.get(key) for key in ("usesCleartextTraffic", "allowBackup", "debuggable")},
                "components": components, "meta_data": [_attributes(item) for item in app.findall("meta-data")] if app is not None else [],
                "warnings": warnings}


def resources(path):
    with zipfile.ZipFile(path) as archive:
        if path.lower().endswith(".aab"):
            from .bundle_resources import bundle_resource_catalog
            return bundle_resource_catalog(archive)
        parser = _arsc(archive)
        # Androguard's pinned parser stores the package/locale public tuples
        # after analysis; these include resources with no default configuration.
        parser._analyse()
        catalog = {}
        for package, locales in parser.values.items():
            for values in locales.values():
                for kind, name, rid in values.get("public", []):
                    catalog[(package, rid)] = (kind, name)
        rows = []
        archive_names = set(archive.namelist())
        value_budget = MAX_RESOURCE_VALUES_BYTES
        for (package, rid), (kind, name) in sorted(catalog.items())[:MAX_RESOURCES]:
            resolved, truncated = _resolved(parser, rid, archive_names) if value_budget > 0 else ([], True)
            size = len(json.dumps(resolved, ensure_ascii=False).encode("utf-8"))
            if size > value_budget:
                resolved, truncated = [], True
                value_budget = 0
            else:
                value_budget -= size
            rows.append({"package": package, "type": kind, "name": name, "resource_id": f"0x{rid:08x}",
                         "resource_name": f"@{package}:{kind}/{name}", "values": resolved, "values_truncated": truncated})
        return {"resources": rows, "total_resources": len(catalog), "index_truncated": len(catalog) > len(rows),
                "values_budget_exhausted": value_budget <= 0, "source": "resources.arsc"}


def resource_xml(path, member):
    with zipfile.ZipFile(path) as archive:
        if not member or member not in archive.namelist():
            raise KeyError("Resource XML path not found")
        data = _read(archive, member, MAX_XML)
        root = _xml(data, proto=path.lower().endswith(".aab"))
        return {"path": member, "xml": _serialized(root), "tree": _tree(root)}


def verify_signature(path):
    if path.lower().endswith(".aab"):
        return {"format": "aab", "verified": None, "verification_supported": False,
                "schemes": {key: None for key in ("v1", "v2", "v3", "v3_1", "v4")},
                "signers": [], "warnings": ["Android App Bundles use JAR signing; APK signature schemes apply to generated APKs."]}
    result = subprocess.run(["apksigner", "verify", "--verbose", "--print-certs", path],
                            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    output = result.stdout + "\n" + result.stderr
    schemes = {key: None for key in ("v1", "v2", "v3", "v3_1", "v4")}
    signers = {}
    warnings, errors = [], []
    for line in output.splitlines():
        scheme = re.match(r"Verified using (v[1-4](?:\.1)?) scheme.*?:\s*(true|false)\s*$", line, re.I)
        if scheme:
            schemes[scheme[1].lower().replace(".", "_")] = scheme[2].lower() == "true"
            continue
        signer = re.match(r"Signer #(\d+) (certificate DN|certificate SHA-256 digest|public key SHA-256 digest):\s*(.*)", line, re.I)
        if signer:
            keys = {"certificate dn": "signer_dn", "certificate sha-256 digest": "cert_sha256",
                    "public key sha-256 digest": "pubkey_sha256"}
            signers.setdefault(int(signer[1]), {})[keys[signer[2].lower()]] = signer[3]
        elif line.startswith("WARNING"):
            warnings.append(line[:1000])
        elif line.startswith(("ERROR", "DOES NOT VERIFY")):
            errors.append(line[:1000])
    if result.returncode and not errors:
        errors.append("apksigner exited with status " + str(result.returncode))
    if schemes["v4"] is not True:
        warnings.append("A detached v4 .idsig was not supplied.")
    with zipfile.ZipFile(path) as archive:
        try:
            root, _ = _manifest_root(path, archive)
            sdk = _attributes(root.find("uses-sdk"))
        except Exception:
            sdk = {}
    ordered = [{"signer_index": key, **signers[key]} for key in sorted(signers)]
    return {"format": "apk", "verified": result.returncode == 0, "verification_supported": True,
            "schemes": schemes, "signers": ordered, **(ordered[0] if ordered else {}),
            "min_sdk": sdk.get("minSdkVersion"), "target_sdk": sdk.get("targetSdkVersion"),
            "warnings": warnings, "errors": errors, "verifier": "apksigner"}
