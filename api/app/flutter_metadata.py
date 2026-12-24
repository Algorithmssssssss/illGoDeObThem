"""Inspect Dart AOT headers and Flutter engine metadata from uploaded archives."""

import io
import re
import struct
from pathlib import PurePosixPath

from elftools.elf.elffile import ELFFile
from fastapi import HTTPException

from .macho import read_macho, THIN_MAGICS

MAX_LIBRARY = 256 * 1024 * 1024
UNIFIED = ("kDartSnapshotData", "kDartSnapshotText")
LEGACY = ("kDartIsolateSnapshotData", "kDartIsolateSnapshotInstructions")
EXPECTED_SYMBOLS = [["_" + name for name in pair] for pair in (UNIFIED, LEGACY)]
# Exact engine revision from Flutter's 3.50.3 bin/internal/engine.version.
ENGINE_RELEASES = {"95122026668d749d712dbdb069255e7385e5029f": "3.50.3"}


def flutter_members(archive, platform):
    if platform == "android":
        paths = [name for name in archive.namelist() if re.fullmatch(r"(?:[^/]+/)?lib/[^/]+/libapp\.so", name)]
        priority = {"arm64-v8a": 0, "armeabi-v7a": 1, "x86_64": 2, "x86": 3}
        return sorted(set(paths), key=lambda name: (priority.get(PurePosixPath(name).parent.name, 10), name))
    return sorted(set(name for name in archive.namelist() if name.endswith("/Frameworks/App.framework/App")))


def choose_member(archive, platform, member):
    members = flutter_members(archive, platform)
    if not members:
        raise HTTPException(422, detail={"code": "NO_AOT_MEMBERS", "message": "No Flutter AOT application libraries found"})
    if member is not None and member not in members:
        raise HTTPException(404, "Flutter AOT member not found")
    return member or members[0], members


def _read_member(archive, member):
    info = archive.getinfo(member)
    if info.file_size > MAX_LIBRARY:
        raise HTTPException(422, "Flutter library exceeds the 256 MiB inspection limit")
    return archive.read(info)


def _elf_symbols(data):
    elf = ELFFile(io.BytesIO(data))
    symbols = {}
    for section in (elf.get_section_by_name(".dynsym"), elf.get_section_by_name(".symtab")):
        if section is None:
            continue
        for symbol in section.iter_symbols():
            name = symbol.name.lstrip("_")
            if not name.startswith("kDart") or "Snapshot" not in name or name in symbols:
                continue
            address, size = symbol["st_value"], symbol["st_size"]
            if not size and isinstance(symbol["st_shndx"], int):
                containing = elf.get_section(symbol["st_shndx"])
                relative = address - containing["sh_addr"]
                if 0 <= relative < containing["sh_size"] and containing["sh_type"] != "SHT_NOBITS":
                    size = containing["sh_size"] - relative
            if not size:
                continue
            offset = next(elf.address_offsets(address, size), None)
            if offset is not None and offset + size <= len(data):
                symbols[name] = {"name": symbol.name, "address": address, "file_offset": offset, "size_bytes": size}
    for symbol in symbols.values():
        later = [other["address"] for other in symbols.values()
                 if symbol["address"] < other["address"] < symbol["address"] + symbol["size_bytes"]]
        if later:
            symbol["size_bytes"] = min(later) - symbol["address"]
    machine = elf["e_machine"]
    arch = {"EM_AARCH64": "arm64", "EM_ARM": "arm", "EM_X86_64": "x86_64", "EM_386": "x86"}.get(machine, machine)
    return symbols, {"architecture": arch, "bits": elf.elfclass, "offset": 0, "size_bytes": len(data)}


def _macho_symbols(data, image):
    base, size = image["offset"], image["size_bytes"]
    endian, wide = THIN_MAGICS[data[base:base + 4]]
    header_size = 32 if wide else 28
    nlist_size = 16 if wide else 12
    count, commands_size = struct.unpack_from(endian + "2I", data, base + 16)
    pos, end = base + header_size, base + header_size + commands_size
    sections = []
    symtab = None
    for _ in range(count):
        command, command_size = struct.unpack_from(endian + "2I", data, pos)
        if command_size < 8 or pos + command_size > end:
            raise ValueError("Invalid Mach-O command bounds")
        if command == 2 and command_size >= 24:
            symtab = struct.unpack_from(endian + "4I", data, pos + 8)
        elif command in (1, 0x19):
            segment_size, section_size = (72, 80) if command == 0x19 else (56, 68)
            nsects = struct.unpack_from(endian + "I", data, pos + (64 if command == 0x19 else 48))[0]
            if segment_size + nsects * section_size > command_size:
                raise ValueError("Invalid Mach-O section table")
            for index in range(nsects):
                sec = pos + segment_size + index * section_size
                address, length, file_offset = struct.unpack_from(endian + ("QQI" if command == 0x19 else "III"), data, sec + 32)
                sections.append((address, length, file_offset))
        pos += command_size
    if symtab is None:
        return {}
    symoff, nsyms, stroff, strsize = symtab
    if symoff + nsyms * nlist_size > size or stroff + strsize > size:
        raise ValueError("Mach-O symbol table is out of bounds")
    symbols = {}
    for index in range(nsyms):
        strx, kind, sec, _, address = struct.unpack_from(endian + ("IBBHQ" if wide else "IBBHI"), data,
                                                            base + symoff + index * nlist_size)
        if kind & 0xe0 or kind & 0xe != 0xe or not 1 <= sec <= len(sections) or strx >= strsize:
            continue
        name_end = data.find(b"\0", base + stroff + strx, base + stroff + strsize)
        if name_end < 0:
            continue
        raw_name = data[base + stroff + strx:name_end].decode("ascii", "replace")
        name = raw_name.lstrip("_")
        if not name.startswith("kDart") or "Snapshot" not in name:
            continue
        section_address, section_size, file_offset = sections[sec - 1]
        relative = address - section_address
        if 0 <= relative < section_size and file_offset + section_size <= size:
            symbols[name] = {"name": raw_name, "address": address, "file_offset": base + file_offset + relative,
                             "size_bytes": section_size - relative, "section": sec}
    for symbol in symbols.values():
        later = [other["address"] for other in symbols.values()
                 if other["section"] == symbol["section"] and other["address"] > symbol["address"]]
        if later:
            symbol["size_bytes"] = min(symbol["size_bytes"], min(later) - symbol["address"])
    return symbols


def _engine_metadata(archive, member, platform):
    engine = (member.rsplit("/", 1)[0] + "/libflutter.so" if platform == "android"
              else member.removesuffix("/App.framework/App") + "/Flutter.framework/Flutter")
    result = {"engine_member": engine, "dart_version": None, "flutter_version": None, "engine_revision": None}
    if engine not in archive.namelist():
        return result
    if archive.getinfo(engine).file_size > MAX_LIBRARY:
        return result
    data = archive.read(engine)
    version = re.search(rb"\b(\d+\.\d+\.\d+(?:-[\w.]+)?) \((stable|beta|dev|main|unknown)\)", data)
    if version:
        result["dart_version"] = version[1].decode()
        result["dart_channel"] = version[2].decode()
    for revision, flutter_version in ENGINE_RELEASES.items():
        if revision.encode() in data:
            result.update(engine_revision=revision, flutter_version=flutter_version,
                          flutter_version_source="exact_engine_revision")
            break
    return result


def inspect_flutter(archive, platform, member=None, architecture=None, slice_offset=None):
    member, members = choose_member(archive, platform, member)
    data = _read_member(archive, member)
    if platform == "android":
        symbols, image = _elf_symbols(data)
        if architecture and architecture != image["architecture"]:
            raise HTTPException(404, "Requested Flutter architecture is absent")
    else:
        from .routes.macho_analysis import _select_image
        image = _select_image(read_macho(io.BytesIO(data), len(data)), architecture, slice_offset)
        symbols = _macho_symbols(data, image)
    variant = "unified" if all(name in symbols for name in UNIFIED) else "legacy" if all(name in symbols for name in LEGACY) else "unknown"
    ro = symbols.get(UNIFIED[0] if variant == "unified" else LEGACY[0])
    header = {}
    if ro:
        start = ro["file_offset"]
        if data[start:start + 4] == b"\xf5\xf5\xdc\xdc":
            end = data.find(b"\0", start + 52, min(start + ro["size_bytes"], start + 4096))
            if end >= 0:
                fingerprint = data[start + 20:start + 52]
                if re.fullmatch(rb"[0-9a-f]{32}", fingerprint):
                    header["snapshot_hash"] = fingerprint.decode()
                features = data[start + 52:end].decode("ascii", "replace")
                header["snapshot_features"] = features.split()
                header["compressed_pointers"] = "compressed-pointers" in features.split()
                header["obfuscated"] = True if "obfuscate" in features.split() else None
    build = symbols.get("kDartSnapshotBuildId")
    if build and build["size_bytes"] == 32:
        start = build["file_offset"]
        header["snapshot_build_id"] = data[start:start + 32].hex()
    names = archive.namelist()
    debug = [name for name in names if name.endswith((".symbols", ".bcsymbolmap")) or ".dSYM/" in name]
    protection = [name for name in names if "projprt" in name.lower() or name.lower().endswith("libtoolchecker.so")]
    return {
        "member": member, "members": members, "architecture": image["architecture"], "bits": image["bits"],
        "slice_offset": image["offset"], "slice_size": image["size_bytes"], "image_uuid": image.get("uuid"), "snapshot_variant": variant,
        "snapshot_symbols": list(symbols.values()), "expected_symbol_sets": EXPECTED_SYMBOLS,
        "debug_symbol_files": debug[:100], "debug_symbol_file_count": len(debug),
        "protection_candidates": protection[:100], "protected": bool(protection) or bool(image.get("encryption_id")),
        "name_decoder_architecture_supported": image["architecture"] in ("arm64", "arm64e", "x86_64"),
        **_engine_metadata(archive, member, platform), **header,
    }
