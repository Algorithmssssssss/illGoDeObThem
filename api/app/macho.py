"""Bounded, static Mach-O inventory for ZIP members (thin and universal)."""

import hashlib
import plistlib
import stat
import struct
import uuid
import zipfile
from xml.parsers.expat import ExpatError
from typing import BinaryIO

THIN_MAGICS = {
    b"\xce\xfa\xed\xfe": ("<", False), b"\xfe\xed\xfa\xce": (">", False),
    b"\xcf\xfa\xed\xfe": ("<", True), b"\xfe\xed\xfa\xcf": (">", True),
}
FAT_MAGICS = {
    b"\xca\xfe\xba\xbe": (">", False), b"\xbe\xba\xfe\xca": ("<", False),
    b"\xca\xfe\xba\xbf": (">", True), b"\xbf\xba\xfe\xca": ("<", True),
}
FILE_TYPES = {1: "object", 2: "executable", 3: "fvmlib", 4: "core", 5: "preload", 6: "dylib", 7: "dylinker", 8: "bundle", 9: "dylib_stub", 10: "dsym", 11: "kext_bundle", 12: "fileset"}
MAX_LOAD_COMMANDS = 16 * 1024 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024 * 1024
HASH_CHUNK = 1024 * 1024


class MachOError(ValueError):
    pass


def read_at(source: BinaryIO, offset: int, length: int, end: int) -> bytes:
    if offset < 0 or length < 0 or offset + length > end:
        raise MachOError("Mach-O data outside the declared file or slice bounds")
    source.seek(offset)
    data = source.read(length)
    if len(data) != length:
        raise MachOError("Truncated Mach-O data")
    return data


def architecture(cpu: int, subtype: int) -> str:
    subtype &= 0x00FFFFFF
    if cpu == 0x0100000C:
        return {0: "arm64", 1: "arm64v8", 2: "arm64e", 3: "arm64.x1", 12: "arm64e.x1"}.get(subtype, f"arm64_subtype_{subtype}")
    if cpu == 12:
        return {0: "arm", 5: "armv4t", 6: "armv6", 7: "armv5tej", 8: "xscale", 9: "armv7", 10: "armv7f", 11: "armv7s", 12: "armv7k", 13: "armv8", 14: "armv6m", 15: "armv7m", 16: "armv7em"}.get(subtype, f"arm_subtype_{subtype}")
    if cpu == 0x01000007:
        return "x86_64h" if subtype == 8 else "x86_64"
    return {7: "i386", 0x0200000C: "arm64_32", 18: "ppc", 0x01000012: "ppc64"}.get(cpu, f"cpu_0x{cpu:x}")


def _slice_metadata(source: BinaryIO, offset: int, size: int) -> dict:
    end = offset + size
    magic = read_at(source, offset, 4, end)
    if magic not in THIN_MAGICS:
        raise MachOError("Universal slice is not a Mach-O image")
    endian, is_64 = THIN_MAGICS[magic]
    header_size = 32 if is_64 else 28
    header = read_at(source, offset, header_size, end)
    cpu, subtype, file_type, count, commands_size, flags = struct.unpack_from(endian + "6I", header, 4)
    if commands_size > MAX_LOAD_COMMANDS or count > commands_size // 8:
        raise MachOError("Invalid or overly large Mach-O load command table")
    commands = read_at(source, offset + header_size, commands_size, end)
    metadata = {
        "architecture": architecture(cpu, subtype), "cpu_type": cpu, "cpu_subtype": subtype,
        "bits": 64 if is_64 else 32, "byte_order": "little" if endian == "<" else "big",
        "file_type": FILE_TYPES.get(file_type, f"unknown_{file_type}"), "flags": flags,
        "offset": offset, "size_bytes": size, "uuid": None, "sha256": None,
        "image_base": None, "text_size": None, "code_signature": None, "encryption_id": None,
        "cryptid": None, "fairplay_encrypted": False, "encryption_command_present": False,
    }
    position = 0
    for _ in range(count):
        if position + 8 > len(commands):
            raise MachOError("Truncated Mach-O load command")
        command, command_size = struct.unpack_from(endian + "2I", commands, position)
        if command_size < 8 or command_size % 4 or position + command_size > len(commands):
            raise MachOError("Invalid Mach-O load command size")
        data = commands[position:position + command_size]
        if command == 0x1B:  # LC_UUID
            if command_size < 24:
                raise MachOError("Truncated LC_UUID")
            metadata["uuid"] = str(uuid.UUID(bytes=data[8:24])).upper()
        elif command in (0x1, 0x19):  # LC_SEGMENT[_64]
            minimum = 72 if command == 0x19 else 56
            if command_size < minimum:
                raise MachOError("Truncated segment command")
            if data[8:24].rstrip(b"\0") == b"__TEXT":
                base, length = struct.unpack_from(endian + ("2Q" if command == 0x19 else "2I"), data, 24)
                metadata.update(image_base=base, text_size=length)
        elif command == 0x1D:  # LC_CODE_SIGNATURE offsets are slice-relative.
            if command_size < 16:
                metadata["code_signature"] = {"error": "Truncated LC_CODE_SIGNATURE"}
            else:
                signature_offset, signature_size = struct.unpack_from(endian + "2I", data, 8)
                if signature_size:
                    metadata["code_signature"] = {"offset": signature_offset, "file_offset": offset + signature_offset, "size_bytes": signature_size}
                    if signature_offset + signature_size > size:
                        metadata["code_signature"]["error"] = "Code signature extends outside its Mach-O slice"
        elif command in (0x21, 0x2C):  # LC_ENCRYPTION_INFO[_64]
            if command_size < 20:
                raise MachOError("Truncated encryption information")
            cryptid = struct.unpack_from(endian + "I", data, 16)[0]
            metadata.update(encryption_id=cryptid, cryptid=cryptid, fairplay_encrypted=bool(cryptid), encryption_command_present=True)
        position += command_size
    return metadata


def read_macho(source: BinaryIO, size: int) -> list[dict]:
    magic = read_at(source, 0, 4, size)
    if magic in THIN_MAGICS:
        return [_slice_metadata(source, 0, size)]
    if magic not in FAT_MAGICS:
        raise MachOError("Selected member is not a Mach-O binary")
    endian, fat64 = FAT_MAGICS[magic]
    count = struct.unpack(endian + "I", read_at(source, 4, 4, size))[0]
    entry_size = 32 if fat64 else 20
    if not 1 <= count <= 64:
        raise MachOError("Invalid universal Mach-O architecture count")
    table = read_at(source, 8, count * entry_size, size)
    ranges = []
    for index in range(count):
        cpu, subtype, offset, length, *_ = struct.unpack_from(endian + ("2I2Q2I" if fat64 else "5I"), table, index * entry_size)
        if offset < 8 + len(table) or length < 4 or offset + length > size:
            raise MachOError("Universal Mach-O slice has invalid bounds")
        ranges.append((offset, length, cpu, subtype))
    ordered = sorted(ranges)
    for previous, current in zip(ordered, ordered[1:]):
        if previous[0] + previous[1] > current[0]:
            raise MachOError("Overlapping universal Mach-O slices")
    slices = []
    for offset, length, cpu, subtype in ordered:
        metadata = _slice_metadata(source, offset, length)
        if metadata["cpu_type"] != cpu or metadata["cpu_subtype"] != subtype:
            raise MachOError("Universal architecture table disagrees with slice header")
        slices.append(metadata)
    return slices


def hash_macho(source: BinaryIO, slices: list[dict]) -> str:
    """Hash the full archive member and each architecture in a single pass."""
    whole = hashlib.sha256()
    digests = [hashlib.sha256() for _ in slices]
    source.seek(0)
    offset = 0
    while chunk := source.read(HASH_CHUNK):
        whole.update(chunk)
        end = offset + len(chunk)
        for item, digest in zip(slices, digests):
            start = max(offset, item["offset"])
            stop = min(end, item["offset"] + item["size_bytes"])
            if start < stop:
                digest.update(chunk[start - offset:stop - offset])
        offset = end
    for item, digest in zip(slices, digests):
        item["sha256"] = digest.hexdigest()
    return whole.hexdigest()


def _regular_file(info: zipfile.ZipInfo) -> bool:
    return not info.is_dir() and not stat.S_ISLNK(info.external_attr >> 16)


def primary_executable(archive: zipfile.ZipFile) -> tuple[str | None, str | None]:
    """Use the top-level Payload application's CFBundleExecutable."""
    for info in archive.infolist():
        parts = info.filename.split("/")
        if len(parts) == 3 and parts[0] == "Payload" and parts[1].endswith(".app") and parts[2] == "Info.plist" and info.file_size <= 2 * 1024 * 1024:
            app_dir = "/".join(parts[:2])
            try:
                plist = plistlib.loads(archive.read(info))
                executable = plist.get("CFBundleExecutable")
                if isinstance(executable, str) and executable and "/" not in executable and executable not in (".", ".."):
                    return app_dir, f"{app_dir}/{executable}"
            except (ValueError, TypeError, AttributeError, plistlib.InvalidFileException, ExpatError):
                pass
            return app_dir, None
    return None, None


def resolve_member(archive: zipfile.ZipFile, member: str | None) -> tuple[zipfile.ZipInfo, str | None]:
    app_dir, main = primary_executable(archive)
    if member is None:
        if not main:
            raise MachOError("Main executable could not be resolved; specify a member from list_macho_members")
        member = main
    if not member or member.startswith("/") or ".." in member.split("/"):
        raise MachOError("Use an IPA archive member path or a path relative to the main .app")
    candidates = [member]
    if not member.startswith("Payload/"):
        candidates.append(f"Payload/{member}")
        if app_dir:
            candidates.append(f"{app_dir}/{member}")
    for candidate in candidates:
        matches = [info for info in archive.infolist() if info.filename == candidate]
        if len(matches) > 1:
            raise MachOError("IPA contains duplicate entries for this member")
        if matches:
            if not _regular_file(matches[0]):
                raise MachOError("Selected member is not a regular file")
            return matches[0], main
    raise KeyError(member)


def list_members(storage_path: str, query: str, offset: int, limit: int, include_hashes: bool) -> dict:
    with zipfile.ZipFile(storage_path) as archive:
        _, main = primary_executable(archive)
        candidates = []
        warnings = []
        for info in archive.infolist():
            if not _regular_file(info) or info.file_size < 4 or query.casefold() not in info.filename.casefold():
                continue
            with archive.open(info) as source:
                magic = source.read(4)
                if magic not in THIN_MAGICS and magic not in FAT_MAGICS:
                    continue
                try:
                    # FAT magic overlaps Java class files; require actual Mach-O slices.
                    slices = read_macho(source, info.file_size)
                except MachOError as exc:
                    if len(warnings) < 30:
                        warnings.append({"member": info.filename, "error": str(exc)})
                    continue
            candidates.append((info, slices))
        candidates.sort(key=lambda item: (item[0].filename != main, item[0].filename))
        results = []
        for info, slices in candidates[offset:offset + limit]:
            digest = None
            if include_hashes:
                with archive.open(info) as source:
                    digest = hash_macho(source, slices)
            results.append({"member": info.filename, "is_main_binary": info.filename == main, "size_bytes": info.file_size,
                            "sha256": digest, "architectures": slices})
    return {"total_matches": len(candidates), "returned_count": len(results), "offset": offset,
            "next_offset": offset + len(results) if offset + len(results) < len(candidates) else None,
            "results": results, "warnings": warnings}
