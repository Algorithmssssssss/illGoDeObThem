"""Lazy analysis of an exact thin slice from an embedded IPA Mach-O member."""

import hashlib
import mmap
import os
import struct
import tempfile
import zipfile
from pathlib import Path

from .binarycache import BINARIES_DIR, cache_path
from .callerscan import find_callers
from .codesize import extract_function_starts
from .dart_decompile import decompile_dart
from .disasm import disassemble_function
from .flutter import flutter_functions, text_range
from .flutter_names import recover_names
from .machoimage import MachOImage
from .objc_metadata import extract_objc_classes
from .symtab import extract_code_symbols


def member_cache_path(ipa_id: str, member: str, slice_offset: int) -> str:
    key = hashlib.sha256(f"{member}\0{slice_offset}".encode()).hexdigest()
    return cache_path(f"{ipa_id}.member.{key}")


def cleanup_members(ipa_id: str) -> None:
    for path in Path(BINARIES_DIR).glob(f"{ipa_id}.member.*.bin"):
        path.unlink(missing_ok=True)


def cache_member(ipa_id: str, storage_path: str, member: str, image: dict) -> str:
    """Cache only the selected architecture slice, streaming it out of the ZIP."""
    offset = image["offset"]
    size = image["size_bytes"]
    path = member_cache_path(ipa_id, member, offset)
    if os.path.isfile(path) and os.path.getsize(path) == size:
        return path
    os.makedirs(BINARIES_DIR, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BINARIES_DIR) as staging, zipfile.ZipFile(storage_path) as archive:
        info = archive.getinfo(member)
        if offset < 0 or size < 32 or offset + size > info.file_size:
            raise ValueError("Selected Mach-O slice extends outside the archive member")
        temporary = os.path.join(staging, "slice")
        with archive.open(info) as source, open(temporary, "wb") as output:
            source.seek(offset)
            remaining = size
            while remaining:
                chunk = source.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError("Truncated archive member while caching Mach-O slice")
                output.write(chunk)
                remaining -= len(chunk)
        os.replace(temporary, path)
    return path


def _is_flutter(storage_path: str, member: str) -> bool:
    suffix = "/Frameworks/App.framework/App"
    if not member.endswith(suffix):
        return False
    engine = member[:-len(suffix)] + "/Frameworks/Flutter.framework/Flutter"
    with zipfile.ZipFile(storage_path) as archive:
        return engine in archive.namelist()


def _native_index(data) -> dict:
    warnings = []
    try:
        start, end = text_range(data)
    except ValueError as exc:
        return {"functions": [], "warnings": [str(exc)]}
    names = {}

    def add_name(address, name, source, class_name=None, is_class_method=None):
        if address is None or not start <= address < end:
            return
        previous = names.get(address)
        if previous:
            if name != previous["name"] and name not in previous["aliases"]:
                previous["aliases"].append(name)
            return
        names[address] = {"address": address, "name": name, "source": source, "aliases": [],
                          "class_name": class_name, "is_class_method": is_class_method}

    try:
        objc = extract_objc_classes(data)
        warnings.extend(objc["warnings"])
        for cls in objc["classes"]:
            for method_key, prefix in (("instance_methods", "-"), ("class_methods", "+")):
                for method in cls.get(method_key, []):
                    add_name(method.get("address"), f"{prefix}[{cls['name']} {method['selector']}]",
                             "objc_method", cls["name"], method_key == "class_methods")
    except Exception as exc:
        warnings.append(f"Objective-C metadata unavailable: {exc}")
    try:
        for symbol in extract_code_symbols(data):
            add_name(symbol["address"], symbol["name"], "symbol")
    except Exception as exc:
        warnings.append(f"Symbol table unavailable: {exc}")
    try:
        starts = extract_function_starts(MachOImage(data, parse_fixups=False))
    except Exception as exc:
        warnings.append(f"Function starts unavailable: {exc}")
        starts = []
    real_starts = {address for address in starts if start <= address < end}
    boundaries = sorted(real_starts.union(names))
    if not real_starts and names:
        warnings.append("LC_FUNCTION_STARTS is absent; function sizes are estimates based on named addresses.")
    functions = []
    for address, next_address in zip(boundaries, boundaries[1:] + [end]):
        fn = names.get(address) or {"address": address, "name": f"sub_{address:x}", "source": "function_start",
                                    "aliases": [], "class_name": None, "is_class_method": None}
        functions.append({**fn, "size": next_address - address, "size_source": "function_starts" if address in real_starts else "named_symbols"})
    if not boundaries:
        warnings.append("No named symbols or LC_FUNCTION_STARTS entries found; a known code address can still be analyzed.")
    return {"functions": functions, "warnings": warnings}


def analyze_member(ipa_id: str, storage_path: str, member: str, image: dict, address: int | None) -> dict:
    path = cache_member(ipa_id, storage_path, member, image)
    is_flutter = _is_flutter(storage_path, member)
    with open(path, "rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if len(data) != image["size_bytes"] or data[:4] != b"\xcf\xfa\xed\xfe" or struct.unpack_from("<2I", data, 4) != (image["cpu_type"], image["cpu_subtype"]):
            raise ValueError("Cached Mach-O slice does not match the selected architecture")
        if address is None:
            if is_flutter:
                try:
                    entries = flutter_functions(data, 0, None)
                    starts = set(extract_function_starts(MachOImage(data, parse_fixups=False)))
                    for fn in entries:
                        fn.setdefault("size_source", "function_starts" if fn["address"] in starts else "named_symbols")
                    recover_names(path, entries)
                    return {"functions": entries, "warnings": [], "flutter_index_version": 2}
                except (ValueError, OSError) as exc:
                    result = _native_index(data)
                    result["warnings"].append(f"Flutter AOT index unavailable: {exc}")
                    result["flutter_index_version"] = 2
                    return result
            result = _native_index(data)
            if image.get("encryption_id"):
                result["warnings"].append("The selected Mach-O contains encrypted code. Decompilation requires a decrypted build.")
            return result
        if image.get("encryption_id"):
            raise ValueError("The selected Mach-O contains encrypted code")
        start, end = text_range(data)
        if not start <= address < end:
            raise ValueError(f"Address 0x{address:x} is outside this member's __text range (0x{start:x}–0x{end:x})")
        warnings = []
        callers = []
        if image["cpu_type"] == 0x0100000C:
            if address % 4:
                raise ValueError("ARM64 function addresses must be 4-byte aligned")
            try:
                callers = find_callers(data, 0, address)[:200]
            except Exception as exc:
                warnings.append(f"Direct caller scan unavailable: {exc}")
        else:
            warnings.append("Direct caller scanning is available for ARM64; x86_64 caller references are omitted.")
        result = disassemble_function(path, address, data, callers=callers)
        if not result.get("ops"):
            raise ValueError("Radare2 could not disassemble a function at the selected address")
        if is_flutter:
            result.update(decompile_dart(path, address))
            result["dart_decoder_version"] = 2
        result["warnings"] = warnings
        return result
