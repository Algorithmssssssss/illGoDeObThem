"""Static, bounded credential and endpoint inventories for mobile archives."""

import base64
import hashlib
import ipaddress
import json
import plistlib
import re
import time
import zipfile
from collections import Counter
from fnmatch import fnmatchcase
from urllib.parse import urlsplit
from xml.parsers.expat import ExpatError

import regex

from .artifact_search import MAX_MEMBER_BYTES, MAX_SEARCH_BYTES, UTF16_RUN, _entropy
from .package_redaction import mask_text, sensitive_key

MAX_SECONDS = 75
MAX_GROUPS = 20000
MAX_LOCATIONS = 50
MAX_STRUCTURED = 16 * 1024 * 1024

# Ordered, named alternatives retain the detector classification and exact bytes.
SECRET = regex.compile(rb"""
    (?P<google>AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-]))
    |(?P<aws_id>(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9]))
    |(?P<stripe>(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,128})
    |(?P<github>gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{30,255})
    |(?P<slack>xox[baprs]-[A-Za-z0-9-]{10,255})
    |(?P<authorization>(?i:Bearer|Basic)\s+[A-Za-z0-9+/_=.:-]{8,2048})
    |(?P<jwt>eyJ[A-Za-z0-9_-]{5,8192}\.[A-Za-z0-9_-]{5,8192}\.[A-Za-z0-9_-]{5,8192})
    |(?P<pem>-----BEGIN\ [A-Z0-9\ ]{0,40}(?:PRIVATE\ KEY|PUBLIC\ KEY|CERTIFICATE)-----[\s\S]{0,65536}?-----END\ [A-Z0-9\ ]{0,60}-----)
    |(?P<sentry>https?://[a-f0-9]{32}(?::[^\s/@]{1,128})?@[^\s\x00"'<>]{3,512})
    |(?P<branch>key_(?:live|test)_[A-Za-z0-9]{20,128})
    |(?P<firebase_app>1:[0-9]{5,20}:(?:android|ios|web):[a-fA-F0-9]{10,64})
    |(?i:(?P<assignment_key>\b(?:api[_-]?key|client[_-]?secret|aws[_-]?secret[_-]?access[_-]?key|secret[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|authorization|password|keystore[_-]?password|store[_-]?password|key[_-]?password|branch[_-]?key|sentry[_-]?dsn))["']?\s*[:=]\s*["']?(?P<assignment_value>[^\s\x00"'<>;,}{\]]{4,512}))
    """, regex.VERBOSE)
OPAQUE = regex.compile(rb"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{64,}={0,2}(?![A-Za-z0-9+/_=-])")
# DNS candidates require a public-looking suffix; URL parsing also accepts IP
# addresses and internal hostnames. A bare name remains a candidate.
HOST = rb"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|gov|edu|biz|info|asia|app|dev|cloud|bank|kh|sg|uk|au|de|jp|cn|th|vn|my|id|la|us|ca|fr|co|ai|me|xyz|site|tech|online|finance|local|internal)"
ENDPOINT = regex.compile(
    rb"(?P<url>https?://[^\s\x00<>\x22\x27\\]{3,2048})"
    rb"|(?P<host>(?<![a-zA-Z0-9.-])\.?" + HOST + rb"(?![a-zA-Z0-9.-]))"
    rb"|(?P<route>(?<![\w./-])(?:/?api(?:/v[0-9]+)?/|/?[a-z][a-z0-9_-]{1,40}/(?:app|api|oauth|auth|services|v[0-9]+|rest)/)[a-zA-Z0-9_./%{}:*?=&-]{1,512})",
    regex.IGNORECASE,
)
KEYSTORE = re.compile(r"\.(?:jks|keystore|p12|pfx|bks|pkcs12)$", re.I)


def _classify(kind, value, key=""):
    lower = value.casefold()
    if lower in {"null", "none", "true", "false", "password", "changeme", "your_api_key", "your_secret", "example", "undefined"} or lower.startswith(("${", "{{", "<", "your_", "replace_", "@string/")):
        return "placeholder", "low"
    if kind in ("google", "branch"):
        return "restricted_api_key", "high"
    if kind == "stripe" and value.startswith("pk_"):
        return "public_identifier", "high"
    if kind in ("aws_id", "firebase_app"):
        return "public_identifier", "high"
    if kind == "pem":
        return ("secret", "high") if "PRIVATE KEY-----" in value else ("public_key", "high")
    if kind == "sentry":
        try:
            return ("secret", "high") if urlsplit(value).password else ("public_identifier", "high")
        except ValueError:
            return "config_candidate", "low"
    if kind == "assignment":
        if "api" in key.lower() and "key" in key.lower():
            return "config_candidate", "medium"
        return "secret", "medium"
    if kind in ("entropy", "keystore"):
        return "config_candidate", "low" if kind == "entropy" else "medium"
    return "secret", "high"


def _mask(value):
    return "[redacted]" if len(value) < 12 else f"{value[:4]}…{value[-4:]}"


def _structured(data, path):
    """Yield structured string fields and decoded Dart defines, without fake offsets."""
    try:
        if path.lower().endswith(".plist"):
            obj = plistlib.loads(data)
        elif path.lower().endswith(".json"):
            obj = json.loads(data)
        else:
            return
    except (ValueError, TypeError, OverflowError, ExpatError, RecursionError, plistlib.InvalidFileException):
        return

    def defines(entries, keys):
        for index, encoded in enumerate(entries[:5000]):
            if not isinstance(encoded, str):
                continue
            try:
                decoded = base64.b64decode(encoded, validate=True).decode()
            except (ValueError, UnicodeError):
                continue
            name, sep, literal = decoded.partition("=")
            if sep:
                yield (*keys, str(index), name), literal, "base64_dart_define"

    def walk(value, keys=(), depth=0):
        if depth > 32:
            return
        if isinstance(value, dict):
            for name, item in value.items():
                yield from walk(item, (*keys, str(name)), depth + 1)
        elif isinstance(value, list):
            if keys and keys[-1].casefold().replace("_", "") == "dartdefines":
                yield from defines(value, keys)
            for index, item in enumerate(value):
                yield from walk(item, (*keys, str(index)), depth + 1)
        elif isinstance(value, str):
            if keys and keys[-1].casefold().replace("_", "") == "dartdefines":
                yield from defines(value.split(","), keys)
            yield keys, value, "structured"

    yield from walk(obj)


def _safe_host(value):
    try:
        value = value.rstrip(".").encode("idna").decode("ascii").lower()
        try:
            ipaddress.ip_address(value)
            return value
        except ValueError:
            pass
        if len(value) <= 253 and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in value.split(".")):
            return value
    except (ValueError, UnicodeError, AttributeError):
        pass
    return None


def _safe_path(path):
    # Query values, fragments, path tokens and credentials must never appear
    # in the endpoint inventory. Retain route names useful for correlation.
    parts = []
    redact_next = False
    for part in path.split("/")[:64]:
        if redact_next or len(part) > 128 or (len(part) >= 20 and _entropy(part) >= 3.6) or mask_text(part) != part:
            parts.append("[redacted]")
        else:
            parts.append(part)
        redact_next = sensitive_key(part) or part.casefold() in {"token", "secret", "credential", "key"}
    return "/".join(parts)


def _endpoint(kind, value):
    value = value.rstrip(".,;:)]}")
    if kind == "route":
        route = value.split("?", 1)[0].split("#", 1)[0]
        if route.endswith((".dart", ".java", ".kt", ".xml", ".png", ".js", ".class")):
            return None
        safe_route = _safe_path(route)
        return {"scheme": None, "host": None, "port": None, "path": safe_route, "kind": "relative_route",
                "credentials_masked": "?" in value or "#" in value or safe_route != route}
    if kind == "host":
        if mask_text(value) != value:
            return None
        host = _safe_host(value.lstrip("."))
        return {"scheme": None, "host": host, "port": None, "path": "", "kind": "host_candidate",
                "credentials_masked": False} if host else None
    try:
        parsed = urlsplit(value)
        host = _safe_host(parsed.hostname)
        port = parsed.port
        if not host or mask_text(host) != host:
            return None
    except ValueError:
        return None
    path = _safe_path(parsed.path)
    return {"scheme": parsed.scheme.lower(), "host": host, "port": port, "path": path, "kind": "url",
            "credentials_masked": bool(parsed.username or parsed.password or parsed.query or parsed.fragment or "[redacted]" in path)}


def _priority(info):
    name = info.filename.lower()
    if name.endswith((".plist", ".json", ".xml", ".arsc", ".pb", ".env", ".properties")):
        return 0
    if name.endswith(("/libapp.so", "/app.framework/app")):
        return 1
    if name.endswith((".dex", ".so")) or "/frameworks/" in name:
        return 2
    if name.endswith((".symbols", ".map")):
        return 5
    return 3


def scan_archive(archive, mode, path_glob=None, include_identifiers=True, include_entropy=True):
    started = time.monotonic()
    deadline = started + MAX_SECONDS
    groups = {}
    skipped = []
    scanned_bytes = scanned_count = 0
    omitted = False
    secret_bytes = 0
    entropy_count = 0
    entries = sorted((info for info in archive.infolist() if not info.is_dir() and
                      (not path_glob or fnmatchcase(info.filename, path_glob))),
                     key=lambda info: (_priority(info), info.filename, info.header_offset))

    def add(key, row, location):
        nonlocal omitted
        if location["offset"] is not None:
            location["file_offset"] = hex(location["offset"])
        if key not in groups:
            if len(groups) >= MAX_GROUPS:
                omitted = True
                return
            groups[key] = {**row, "locations": [], "hit_count": 0}
        group = groups[key]
        group["hit_count"] += 1
        if location not in group["locations"] and len(group["locations"]) < MAX_LOCATIONS:
            group["locations"].append(location)

    def secret(kind, value, location, field=""):
        nonlocal secret_bytes, entropy_count, omitted
        if not value or len(value) > MAX_MEMBER_BYTES:
            return
        classification, confidence = _classify(kind, value, field)
        if not include_identifiers and classification in ("public_identifier", "public_key"):
            return
        encoded_size = len(value.encode())
        key = hashlib.sha256(value.encode()).hexdigest()
        if key not in groups:
            if kind == "entropy" and entropy_count >= 5000:
                omitted = True
                return
            if secret_bytes + encoded_size > 32 * 1024 * 1024 or len(groups) >= MAX_GROUPS:
                omitted = True
                return
            secret_bytes += encoded_size
            if kind == "entropy":
                entropy_count += 1
        # Empty previews and only a fingerprint for long or opaque strings.
        preview = _mask(value) if kind in ("google", "aws_id", "firebase_app", "stripe", "github", "branch") else "[redacted]"
        row = {"finding_id": key, "detector": kind, "classification": classification, "confidence": confidence,
               "masked_value": preview, "full_value": value, "size_bytes": encoded_size,
               "entropy": round(_entropy(value), 3)}
        if field:
            row["field"] = mask_text(field)
        if key in groups:
            old = groups[key]
            if old["confidence"] != "high" and confidence == "high":
                old.update(row)
        add(key, row, location)

    def inspect_view(view, info, encoding, base=None, stride=1, field=None):
        pattern = SECRET if mode == "secrets" else ENDPOINT
        for match in pattern.finditer(view, timeout=max(0.01, deadline - time.monotonic())):
            kind = match.lastgroup
            if time.monotonic() >= deadline:
                raise TimeoutError
            if kind in ("assignment_key", "assignment_value"):
                kind = "assignment"
                raw = match["assignment_value"]
                start = match.start("assignment_value")
                name = match["assignment_key"].decode("ascii")
                recognized = SECRET.fullmatch(raw, timeout=0.1)
                if recognized and recognized.lastgroup not in ("assignment_key", "assignment_value"):
                    kind = recognized.lastgroup
            else:
                raw = match.group()
                start = match.start()
                name = ""
            value = raw.decode("utf-8", "replace")
            location = {"member_path": info.filename, "offset": base + start * stride if base is not None else None,
                        "encoding": encoding, "length": len(raw) * stride, "field": field}
            if mode == "secrets":
                secret(kind, value, location, name)
            else:
                row = _endpoint(kind, value)
                if row:
                    key = tuple(row[name] for name in ("kind", "scheme", "host", "port", "path"))
                    add(key, row, location)
        if mode == "secrets" and include_entropy and field is None:
            for match in OPAQUE.finditer(view, timeout=max(0.01, deadline - time.monotonic())):
                if time.monotonic() >= deadline:
                    raise TimeoutError
                raw = match.group()
                if len(raw) > 1024 * 1024:
                    omitted = True
                    continue
                minimum_entropy = 3.5 if re.fullmatch(rb"[a-fA-F0-9]+", raw) else 4.0
                if _entropy(raw) < minimum_entropy:
                    continue
                secret("entropy", raw.decode("ascii"), {"member_path": info.filename,
                       "offset": base + match.start() * stride if base is not None else None,
                       "encoding": encoding, "length": len(raw) * stride, "field": None})

    for index, info in enumerate(entries):
        if time.monotonic() >= deadline:
            skipped.append({"path": info.filename, "reason": "time budget", "remaining_members": len(entries) - index})
            break
        if info.file_size > MAX_MEMBER_BYTES or scanned_bytes + info.file_size > MAX_SEARCH_BYTES:
            skipped.append({"path": info.filename, "reason": "size budget"})
            continue
        try:
            data = archive.read(info)
            scanned_bytes += len(data)
            if mode == "secrets" and KEYSTORE.search(info.filename):
                # Keystore file presence is separate from a recovered password/key.
                key = hashlib.sha256(("keystore:" + info.filename).encode()).hexdigest()
                add(key, {"finding_id": key, "detector": "keystore", "classification": "config_candidate",
                          "confidence": "medium", "masked_value": "[keystore file]", "full_value": None,
                          "size_bytes": info.file_size, "entropy": None},
                    {"member_path": info.filename, "offset": 0, "encoding": "file", "length": info.file_size, "field": None})
            inspect_view(data, info, "utf8", 0)
            if data and (b"\0" in data[:4096] or info.filename.lower().endswith((".arsc", ".xml"))):
                for run in UTF16_RUN.finditer(data, timeout=max(0.01, deadline - time.monotonic())):
                    if run.end() - run.start() >= 16:
                        inspect_view(run.group()[::2], info, "utf16le", run.start(), 2)
            if info.file_size <= MAX_STRUCTURED:
                for keys, value, encoding in _structured(data, info.filename):
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    field = ".".join(keys)
                    if mode == "secrets" and keys and sensitive_key(keys[-1]):
                        secret("assignment", value, {"member_path": info.filename, "offset": None,
                               "encoding": encoding, "length": len(value.encode()), "field": mask_text(field)}, keys[-1])
                    if mode == "endpoints" and keys:
                        inspect_view(keys[-1].encode(), info, encoding, field=mask_text(field))
                    inspect_view(value.encode(), info, encoding, field=mask_text(field))
            scanned_count += 1
        except TimeoutError:
            skipped.append({"path": info.filename, "reason": "time budget; member partially scanned", "remaining_members": len(entries) - index - 1})
            break
        except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, NotImplementedError):
            skipped.append({"path": info.filename, "reason": "member could not be inspected"})

    rows = list(groups.values())
    for row in rows:
        row["locations_truncated"] = row["hit_count"] > len(row["locations"])
    if mode == "secrets":
        rank = {"high": 0, "medium": 1, "low": 2}
        rows.sort(key=lambda row: (rank[row["confidence"]], row["detector"], row["finding_id"]))
    else:
        rank = {"url": 0, "relative_route": 1, "host_candidate": 2}
        rows.sort(key=lambda row: (rank[row["kind"]], row["host"] or "", row["path"], row["scheme"] or ""))
    counts = Counter(row["classification"] if mode == "secrets" else row["kind"] for row in rows)
    pairs = _aws_pairs(rows) if mode == "secrets" else None
    return {"results": rows, **({"aws_pair_candidates": pairs} if pairs is not None else {}), "total_matches": len(rows), "counts": dict(counts),
            "coverage": {"matched_members": len(entries), "scanned_members": scanned_count,
                         "scanned_bytes": scanned_bytes, "skipped": skipped[:100], "skipped_count": len(skipped),
                         "group_or_value_budget_reached": omitted},
            "incomplete": bool(skipped or omitted), "elapsed_seconds": round(time.monotonic() - started, 2)}


def _aws_pairs(rows):
    ids_by_member = {}
    for row in rows:
        if row["detector"] == "aws_id":
            for location in row["locations"]:
                ids_by_member.setdefault(location["member_path"], set()).add(row["finding_id"])
    pairs = []
    for row in rows:
        field = re.sub(r"[^a-z]", "", row.get("field", "").casefold())
        if "awssecretaccesskey" not in field:
            continue
        for location in row["locations"]:
            path = location["member_path"]
            for access_id in sorted(ids_by_member.get(path, ())):
                candidate = {"access_key_finding_id": access_id, "secret_finding_id": row["finding_id"],
                             "member_path": path, "confidence": "co_located_candidates"}
                if candidate not in pairs:
                    pairs.append(candidate)
                if len(pairs) >= 100:
                    return pairs
    return pairs


def _pin(value, algorithm="SHA-256"):
    if not isinstance(value, str):
        return None
    value = value.strip()
    try:
        binary = base64.b64decode(value, validate=True)
    except ValueError:
        return None
    algorithm = algorithm.upper()
    size = {"SHA-256": 32, "SHA-512": 64}.get(algorithm)
    if size is None or len(binary) != size:
        return None
    return {"algorithm": algorithm, "spki_sha": base64.b64encode(binary).decode("ascii")}


def ios_pins(archive):
    from .ios_package import _main_info, _plist

    path = _main_info(archive)
    info = _plist(archive, path)
    ats = info.get("NSAppTransportSecurity", {}) if isinstance(info, dict) else {}
    domain_config = ats.get("NSPinnedDomains", {}) if isinstance(ats, dict) else {}
    domains = []
    warnings = []
    if not isinstance(domain_config, dict):
        domain_config = {}
        warnings.append("NSPinnedDomains is not a dictionary")
    for name, config in sorted(domain_config.items()):
        host = _safe_host(name)
        if not host or not isinstance(config, dict):
            continue
        pins = []
        for key, role in (("NSPinnedCAIdentities", "ca"), ("NSPinnedLeafIdentities", "leaf")):
            values = config.get(key, [])
            if not isinstance(values, list):
                continue
            for item in values:
                pin = _pin(item.get("SPKI-SHA256-BASE64")) if isinstance(item, dict) else None
                if pin:
                    pins.append({**pin, "role": role})
                else:
                    warnings.append(f"Invalid SPKI pin for {host}")
        domains.append({"domain": host, "include_subdomains": bool(config.get("NSIncludesSubdomains", False)),
                        "pins": pins, "source_path": path})
    return {"platform": "ios", "configuration_source": path, "configuration_declared": bool(domain_config),
            "domains": domains, **_pin_summary(domains), "warnings": warnings, "coverage": "main application ATS NSPinnedDomains"}


def android_pins(configs, reference):
    import xml.etree.ElementTree as ET

    domains = []
    warnings = []
    for config in configs:
        path = config["path"]
        root = ET.fromstring(config["xml"])
        if root.tag != "network-security-config":
            warnings.append(f"Unexpected root in {path}")
            continue

        def visit(node, inherited=None, expiration=None):
            pinset = node.find("pin-set")
            if pinset is not None:
                expiration = pinset.get("expiration")
                inherited = []
                for item in pinset.findall("pin"):
                    pin = _pin(item.text, item.get("digest", "SHA-256"))
                    if pin:
                        inherited.append(pin)
                    else:
                        warnings.append(f"Invalid pin in {path}")
            for item in node.findall("domain"):
                host = _safe_host((item.text or "").strip())
                if host:
                    domains.append({"domain": host, "include_subdomains": item.get("includeSubdomains") == "true",
                                    "pins": inherited or [], "expiration": expiration, "source_path": path})
            for child in node.findall("domain-config"):
                visit(child, inherited, expiration)

        for child in root.findall("domain-config"):
            visit(child)
    if reference and not configs:
        warnings.append("Declared networkSecurityConfig could not be resolved")
    return {"platform": "android", "configuration_declared": bool(reference), "configuration_reference": reference,
            "configuration_sources": [config["path"] for config in configs], "domains": domains, **_pin_summary(domains), "warnings": warnings,
            "coverage": "base manifest network security configuration"}



def _pin_summary(domains):
    pins = sorted({(pin["algorithm"], pin["spki_sha"]) for row in domains for pin in row["pins"]})
    return {"pinned_domains": sorted({row["domain"] for row in domains if row["pins"]}),
            "spki_hashes": [{"algorithm": algorithm, "spki_sha": value} for algorithm, value in pins]}
