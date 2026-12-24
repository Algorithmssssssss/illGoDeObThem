"""Decode embedded Apple code-signing metadata; cryptographic trust is separate."""

import base64
import hashlib
import plistlib
import struct
import subprocess
from dataclasses import dataclass
from datetime import datetime
from xml.parsers.expat import ExpatError

from .macho import MachOError, MAX_SIGNATURE_BYTES, read_at

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_ENTITLEMENTS = 0xFADE7171
CSMAGIC_DER_ENTITLEMENTS = 0xFADE7172
CSMAGIC_BLOBWRAPPER = 0xFADE0B01
SLOT_NAMES = {
    0: "code_directory", 1: "info_plist", 2: "requirements", 3: "resource_directory",
    4: "application", 5: "entitlements", 7: "der_entitlements", 8: "launch_constraint_self",
    9: "launch_constraint_parent", 10: "launch_constraint_responsible", 11: "library_constraint",
    0x10000: "cms_signature", 0x10001: "identification", 0x10002: "ticket",
}
HASH_TYPES = {1: ("sha1", "sha1"), 2: ("sha256", "sha256"), 3: ("sha256_truncated", "sha256"), 4: ("sha384", "sha384")}
FLAGS = {0x2: "adhoc", 0x4: "get_task_allow", 0x8: "installer", 0x100: "hard", 0x200: "kill", 0x400: "check_expiration", 0x800: "restrict", 0x1000: "enforcement", 0x2000: "library_validation", 0x10000: "runtime", 0x20000: "linker_signed"}
MAX_DER_BYTES = 8 * 1024 * 1024


def slot_name(slot: int) -> str:
    if 0x1000 <= slot < 0x1005:
        return f"alternate_code_directory_{slot - 0x1000}"
    return SLOT_NAMES.get(slot, f"slot_{slot}")


def _string(blob: bytes, offset: int, minimum: int) -> str | None:
    if not offset:
        return None
    if not minimum <= offset < len(blob):
        raise MachOError("CodeDirectory string offset is outside the blob")
    end = blob.find(b"\0", offset)
    if end < 0 or end - offset > 4096:
        raise MachOError("Invalid or overly long CodeDirectory string")
    return blob[offset:end].decode("utf-8", errors="replace")


def code_directory(blob: bytes, slot: int, code_slot_offset: int, code_slot_limit: int) -> dict:
    if len(blob) < 44:
        raise MachOError("Truncated CodeDirectory header")
    _, length, version, flags, hash_offset, ident_offset, n_special, n_code, code_limit = struct.unpack_from(">9I", blob)
    if length != len(blob):
        raise MachOError("Invalid CodeDirectory length")
    hash_size, hash_type, platform, page_size = struct.unpack_from(">4B", blob, 36)
    minimum = 44
    for supported_version, header_size in ((0x20100, 48), (0x20200, 52), (0x20300, 64), (0x20400, 88), (0x20500, 96), (0x20600, 108)):
        if version >= supported_version:
            minimum = header_size
    if len(blob) < minimum:
        raise MachOError("Truncated versioned CodeDirectory header")
    if not 1 <= hash_size <= 64 or not minimum <= hash_offset <= len(blob) or n_special * hash_size > hash_offset - minimum or n_code * hash_size > len(blob) - hash_offset:
        raise MachOError("CodeDirectory hash slots exceed blob bounds")
    if page_size > 63:
        raise MachOError("Invalid CodeDirectory page size")
    hash_name, algorithm = HASH_TYPES.get(hash_type, (f"unknown_{hash_type}", None))
    digest = hashlib.new(algorithm, blob).hexdigest() if algorithm else None
    special = []
    for index in range(1, min(n_special, 256) + 1):
        start = hash_offset - index * hash_size
        value = blob[start:start + hash_size]
        special.append({"slot": -index, "name": slot_name(index), "hash": value.hex(), "present": any(value)})
    code_end = min(n_code, code_slot_offset + code_slot_limit)
    code_slots = []
    for index in range(code_slot_offset, code_end):
        start = hash_offset + index * hash_size
        code_slots.append({"slot": index, "hash": blob[start:start + hash_size].hex()})
    result = {"slot": slot, "slot_name": slot_name(slot), "version": f"0x{version:x}", "flags": flags,
              "flag_names": [name for bit, name in FLAGS.items() if flags & bit], "identifier": _string(blob, ident_offset, minimum),
              "team_id": _string(blob, struct.unpack_from(">I", blob, 48)[0], minimum) if version >= 0x20200 else None,
              "hash_type": hash_type, "hash_name": hash_name, "hash_size": hash_size, "cdhash": digest[:40] if digest else None,
              "code_directory_digest": digest, "platform": platform, "page_size_log2": page_size,
              "page_size_bytes": 1 << page_size if page_size else None, "code_limit": code_limit,
              "special_slot_count": n_special, "special_slots": special, "special_slots_truncated": n_special > len(special),
              "code_slot_count": n_code, "code_slots": code_slots, "code_slot_offset": code_slot_offset,
              "next_code_slot_offset": code_end if code_slot_limit and code_end < n_code else None}
    if version >= 0x20100:
        result["scatter_offset"] = struct.unpack_from(">I", blob, 44)[0]
    if version >= 0x20300:
        result["code_limit_64"] = struct.unpack_from(">Q", blob, 56)[0]
        if result["code_limit_64"]:
            result["code_limit"] = result["code_limit_64"]
    if version >= 0x20400:
        base, size, segment_flags = struct.unpack_from(">3Q", blob, 64)
        result["executable_segment"] = {"base": base, "limit": size, "flags": segment_flags}
    if version >= 0x20500:
        result["runtime"], result["pre_encrypt_offset"] = struct.unpack_from(">2I", blob, 88)
    return result


@dataclass
class DERNode:
    tag: int
    value: memoryview
    encoded: memoryview


def _der_nodes(data: bytes | memoryview) -> list[DERNode]:
    """Read definite-length, single-octet tags used by Apple's DER entitlements and CMS wrappers."""
    view = memoryview(data)
    offset = 0
    nodes = []
    while offset < len(view):
        start = offset
        if offset + 2 > len(view):
            raise MachOError("Truncated DER element")
        tag, length = view[offset], view[offset + 1]
        offset += 2
        if tag & 0x1F == 0x1F:
            raise MachOError("Unsupported high-number DER tag")
        if length & 0x80:
            length_bytes = length & 0x7F
            if not 1 <= length_bytes <= 4 or offset + length_bytes > len(view):
                raise MachOError("Unsupported or truncated DER length")
            length = int.from_bytes(view[offset:offset + length_bytes], "big")
            offset += length_bytes
        end = offset + length
        if end > len(view):
            raise MachOError("DER value extends outside its container")
        nodes.append(DERNode(tag, view[offset:end], view[start:end]))
        if len(nodes) > 100_000:
            raise MachOError("Too many DER elements")
        offset = end
    return nodes


def _only_node(data: bytes | memoryview, tag: int) -> DERNode:
    nodes = _der_nodes(data)
    if len(nodes) != 1 or nodes[0].tag != tag:
        raise MachOError(f"Expected DER tag 0x{tag:02x}")
    return nodes[0]


def _integer(node: DERNode) -> int:
    if node.tag != 2 or not 1 <= len(node.value) <= 32:
        raise MachOError("Invalid DER integer")
    return int.from_bytes(node.value, "big", signed=True)


def _der_dictionary(node: DERNode, depth: int) -> dict:
    if depth > 32:
        raise MachOError("DER entitlements nesting is too deep")
    dictionary = {}
    for entry in _der_nodes(node.value):
        if entry.tag != 0x30:
            raise MachOError("Invalid DER dictionary entry")
        pair = _der_nodes(entry.value)
        if len(pair) != 2 or pair[0].tag not in (0x0C, 0x13, 0x16):
            raise MachOError("DER dictionary entry must contain a string key and value")
        key = bytes(pair[0].value).decode("utf-8")
        if key in dictionary:
            raise MachOError("Duplicate DER entitlement key")
        dictionary[key] = _der_value(pair[1], depth + 1)
    return dictionary


def _der_value(node: DERNode, depth: int):
    if depth > 32:
        raise MachOError("DER entitlements nesting is too deep")
    if node.tag in (0x0C, 0x13, 0x16):
        return bytes(node.value).decode("utf-8")
    if node.tag == 1 and len(node.value) == 1:
        return bool(node.value[0])
    if node.tag == 2:
        return _integer(node)
    if node.tag == 4:
        return _json_value(bytes(node.value))
    if node.tag == 5 and not node.value:
        return None
    if node.tag == 0x30:
        return [_der_value(child, depth + 1) for child in _der_nodes(node.value)]
    if node.tag in (0x31, 0xB0):
        return _der_dictionary(node, depth + 1)
    raise MachOError(f"Unsupported DER entitlement tag 0x{node.tag:02x}")


def der_entitlements(data: bytes) -> tuple[int | None, dict]:
    if len(data) > MAX_DER_BYTES:
        raise MachOError("DER entitlements exceed the inspection size limit")
    roots = _der_nodes(data)
    if len(roots) != 1:
        raise MachOError("Expected a single DER entitlements dictionary")
    root = roots[0]
    if root.tag == 0x70:  # Application[16], version and dictionary Context[16].
        fields = _der_nodes(root.value)
        if len(fields) != 2 or fields[1].tag != 0xB0:
            raise MachOError("Invalid versioned DER entitlements envelope")
        return _integer(fields[0]), _der_dictionary(fields[1], 0)
    if root.tag in (0x31, 0xB0):
        return None, _der_dictionary(root, 0)
    raise MachOError("Unknown DER entitlements dictionary format")


def _json_value(value):
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii")}
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    if isinstance(value, plistlib.UID):
        return value.data
    return value


def _cms_signers(data: bytes) -> list[dict]:
    outer = _der_nodes(_only_node(data, 0x30).value)
    if len(outer) != 2 or outer[0].tag != 6 or bytes(outer[0].value) != b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" or outer[1].tag != 0xA0:
        raise MachOError("CMS content is not SignedData")
    signed_data = _der_nodes(_only_node(outer[1].value, 0x30).value)
    if not signed_data or signed_data[-1].tag != 0x31:
        raise MachOError("Missing CMS signer-info set")
    signers = []
    for signer in _der_nodes(signed_data[-1].value):
        if signer.tag != 0x30:
            raise MachOError("Invalid CMS signer info")
        fields = _der_nodes(signer.value)
        if len(fields) < 2:
            raise MachOError("Truncated CMS signer info")
        identifier = fields[1]
        if identifier.tag == 0x30:
            parts = _der_nodes(identifier.value)
            if len(parts) != 2 or parts[0].tag != 0x30:
                raise MachOError("Invalid CMS issuer-and-serial identifier")
            signers.append({"issuer_der": bytes(parts[0].encoded), "serial": _integer(parts[1])})
        elif identifier.tag == 0x80:
            signers.append({"subject_key_id": bytes(identifier.value)})
        else:
            raise MachOError("Unknown CMS signer identifier")
    return signers


def cms_metadata(data: bytes) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID

    result = {"certificates": [], "signing_identities": [], "warnings": []}
    if not data:
        return result
    if len(data) > 16 * 1024 * 1024:
        raise MachOError("CMS signature exceeds inspection size limit")
    try:
        certificates = pkcs7.load_der_pkcs7_certificates(data)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise MachOError(f"Could not decode CMS certificates: {exc}") from exc
    if len(certificates) > 256:
        raise MachOError("Too many embedded CMS certificates")
    try:
        signers = _cms_signers(data)
    except MachOError as exc:
        # Some Apple CMS blobs use BER indefinite-length containers.
        # OpenSSL can normalize these to definite-length DER, allowing
        # the same issuer-and-serial parser to identify embedded signers.
        try:
            normalized = subprocess.run(
                ["openssl", "cms", "-cmsout", "-inform", "DER", "-outform", "DER"],
                input=data, capture_output=True, timeout=10,
            )
            if normalized.returncode or not 0 < len(normalized.stdout) <= 16 * 1024 * 1024:
                raise MachOError("CMS normalization failed")
            signers = _cms_signers(normalized.stdout)
            result["signer_encoding_normalized"] = True
        except (OSError, subprocess.TimeoutExpired, MachOError):
            signers = []
            result["warnings"].append(f"Could not identify CMS signers: {exc}")
    matched = set()
    for cert in certificates:
        try:
            key_id = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
        except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
            key_id = None
        try:
            is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
            is_ca = None
        subject = cert.subject.rfc4514_string()
        names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        units = cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        info = {"subject": subject, "issuer": cert.issuer.rfc4514_string(), "common_name": names[0].value if names else None,
                "organizational_units": [unit.value for unit in units], "serial_number": format(cert.serial_number, "x"),
                "sha256": cert.fingerprint(hashes.SHA256()).hex(), "sha1": cert.fingerprint(hashes.SHA1()).hex(),
                "not_valid_before": cert.not_valid_before_utc.isoformat(), "not_valid_after": cert.not_valid_after_utc.isoformat(),
                "is_ca": is_ca, "is_cms_signer": False}
        for index, signer in enumerate(signers):
            if ("serial" in signer and cert.serial_number == signer["serial"] and cert.issuer.public_bytes() == signer["issuer_der"]) or (key_id is not None and signer.get("subject_key_id") == key_id):
                matched.add(index)
                info["is_cms_signer"] = True
        result["certificates"].append(info)
        if info["is_cms_signer"]:
            result["signing_identities"].append({"common_name": info["common_name"], "subject": subject, "certificate_sha256": info["sha256"], "organizational_units": info["organizational_units"]})
    if len(matched) < len(signers):
        result["warnings"].append("One or more CMS signer identifiers have no matching embedded certificate.")
    return result


def _signature_blobs(data: bytes) -> list[tuple[int, int, bytes]]:
    if len(data) < 8:
        raise MachOError("Truncated code signature")
    magic, length = struct.unpack_from(">2I", data)
    if length < 8 or length > len(data):
        raise MachOError("Code signature length exceeds LC_CODE_SIGNATURE")
    if magic == CSMAGIC_CODEDIRECTORY:
        return [(0, 0, data[:length])]
    if magic != CSMAGIC_EMBEDDED_SIGNATURE or length < 12:
        raise MachOError(f"Unsupported embedded signature magic 0x{magic:08x}")
    count = struct.unpack_from(">I", data, 8)[0]
    table_end = 12 + count * 8
    if count > 1024 or table_end > length:
        raise MachOError("Invalid embedded signature index table")
    ranges = []
    seen_slots = set()
    for index in range(count):
        slot, offset = struct.unpack_from(">2I", data, 12 + index * 8)
        if slot in seen_slots:
            raise MachOError("Duplicate signature slot index")
        seen_slots.add(slot)
        if offset < table_end or offset + 8 > length:
            raise MachOError("Signature slot offset is outside the SuperBlob")
        _, blob_length = struct.unpack_from(">2I", data, offset)
        if blob_length < 8 or offset + blob_length > length:
            raise MachOError("Signature slot length exceeds the SuperBlob")
        ranges.append((slot, offset, blob_length))
    ordered = sorted(ranges, key=lambda item: item[1])
    for previous, current in zip(ordered, ordered[1:]):
        if previous[1] + previous[2] > current[1]:
            raise MachOError("Overlapping signature slots")
    return [(slot, offset, data[offset:offset + blob_length]) for slot, offset, blob_length in ranges]


def inspect_slice_signature(source, image: dict, code_slot_offset: int, code_slot_limit: int, include_raw_der: bool) -> dict:
    result = {"architecture": image["architecture"], "uuid": image["uuid"], "offset": image["offset"],
              "signature_status": "unsigned", "identifier": None, "team_id": None, "slots": [], "code_directories": [],
              "entitlements": None, "der_entitlements": None, "der_entitlements_version": None,
              "cms": None, "warnings": [], "verification": "metadata_only"}
    location = image["code_signature"]
    if not location:
        return result
    result["signature_status"] = "present"
    try:
        if location.get("error"):
            raise MachOError(location["error"])
        if location["size_bytes"] > MAX_SIGNATURE_BYTES:
            raise MachOError("Embedded code signature exceeds inspection size limit")
        data = read_at(source, location["file_offset"], location["size_bytes"], image["offset"] + image["size_bytes"])
        result["signature_sha256"] = hashlib.sha256(data).hexdigest()
        blobs = _signature_blobs(data)
    except MachOError as exc:
        result.update(signature_status="malformed", warnings=[str(exc)])
        return result
    for slot, offset, blob in blobs:
        magic = struct.unpack_from(">I", blob)[0]
        slot_info = {"slot": slot, "name": slot_name(slot), "offset": offset, "magic": f"0x{magic:08x}",
                     "size_bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}
        result["slots"].append(slot_info)
        try:
            if magic == CSMAGIC_CODEDIRECTORY and (slot == 0 or 0x1000 <= slot < 0x1005):
                result["code_directories"].append(code_directory(blob, slot, code_slot_offset, code_slot_limit))
            elif slot == 5 and magic == CSMAGIC_ENTITLEMENTS:
                if len(blob) - 8 > MAX_DER_BYTES:
                    raise MachOError("Entitlements plist exceeds the inspection size limit")
                value = plistlib.loads(blob[8:])
                if not isinstance(value, dict):
                    raise MachOError("Entitlements plist does not contain a dictionary")
                result["entitlements"] = _json_value(value)
            elif slot == 7 and magic == CSMAGIC_DER_ENTITLEMENTS:
                if include_raw_der and len(blob) - 8 <= MAX_DER_BYTES:
                    result["der_entitlements_base64"] = base64.b64encode(blob[8:]).decode("ascii")
                version, value = der_entitlements(blob[8:])
                result.update(der_entitlements_version=version, der_entitlements=value)
            elif slot == 0x10000 and magic == CSMAGIC_BLOBWRAPPER:
                result["cms"] = cms_metadata(blob[8:])
                result["warnings"].extend(result["cms"]["warnings"])
            elif slot in (0, 5, 7, 0x10000) or 0x1000 <= slot < 0x1005:
                raise MachOError("Slot magic does not match its declared type")
        except (ValueError, TypeError, ImportError, OverflowError, struct.error, ExpatError, plistlib.InvalidFileException) as exc:
            slot_info["error"] = str(exc)
            result["warnings"].append(f"{slot_info['name']}: {exc}")
    directories = result["code_directories"]
    if directories:
        primary = next((directory for directory in directories if directory["slot"] == 0), directories[0])
        result.update(identifier=primary["identifier"], team_id=primary["team_id"], adhoc=bool(primary["flags"] & 2), cdhash=primary["cdhash"])
    else:
        result["warnings"].append("No readable CodeDirectory in embedded signature")
    if result["entitlements"] is not None and result["der_entitlements"] is not None:
        result["entitlements_match"] = result["entitlements"] == result["der_entitlements"]
    else:
        result["entitlements_match"] = None
    if result["warnings"]:
        result["signature_status"] = "partial"
    return result
