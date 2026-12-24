"""Map file-backed native ranges to image virtual addresses."""

import io
import struct

from .macho import FAT_MAGICS, THIN_MAGICS, MachOError, read_at, read_macho


def _macho_ranges(source, size):
    ranges = []
    for image in read_macho(source, size):
        offset = image["offset"]
        endian = "<" if image["byte_order"] == "little" else ">"
        header_size = 32 if image["bits"] == 64 else 28
        count, commands_size = struct.unpack(endian + "2I", read_at(source, offset + 16, 8, size))
        commands = read_at(source, offset + header_size, commands_size, size)
        position = 0
        for _ in range(count):
            command, command_size = struct.unpack_from(endian + "2I", commands, position)
            if command in (1, 0x19):
                address, virtual_size, file_offset, file_size = struct.unpack_from(
                    endian + ("4Q" if command == 0x19 else "4I"), commands, position + 24)
                if file_size and file_offset + file_size <= image["size_bytes"]:
                    ranges.append({
                        "name": commands[position + 8:position + 24].rstrip(b"\0").decode("ascii", "replace"),
                        "file_offset": offset + file_offset, "size_bytes": file_size,
                        "vaddr": address, "virtual_size": virtual_size,
                        "architecture": image["architecture"], "slice_offset": offset,
                    })
            position += command_size
    return ranges


def _elf_ranges(source, size):
    ident = read_at(source, 0, 16, size)
    if ident[4] not in (1, 2) or ident[5] not in (1, 2):
        return []
    wide = ident[4] == 2
    endian = "<" if ident[5] == 1 else ">"
    layout = endian + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH")
    header = struct.unpack(layout, read_at(source, 16, struct.calcsize(layout), size))
    machine, phoff, phentsize, phnum = header[1], header[4], header[8], header[9]
    layout = endian + ("II6Q" if wide else "8I")
    if phentsize < struct.calcsize(layout) or phnum > 4096 or phoff + phentsize * phnum > size:
        return []
    architecture = {3: "x86", 40: "arm", 62: "x86_64", 183: "arm64", 243: "riscv"}.get(machine, str(machine))
    ranges = []
    for index in range(phnum):
        fields = struct.unpack(layout, read_at(source, phoff + phentsize * index, struct.calcsize(layout), size))
        if fields[0] != 1:  # PT_LOAD
            continue
        if wide:
            _, _, offset, address, _, file_size, memory_size, _ = fields
        else:
            _, offset, address, _, file_size, memory_size, _, _ = fields
        if file_size and offset + file_size <= size:
            ranges.append({"name": f"PT_LOAD[{index}]", "file_offset": offset,
                           "size_bytes": file_size, "vaddr": address,
                           "virtual_size": memory_size, "architecture": architecture})
    return ranges


def binary_ranges_from_stream(source, size):
    try:
        magic = read_at(source, 0, min(4, size), size)
        if magic == b"\x7fELF":
            return "elf", _elf_ranges(source, size)
        if magic in THIN_MAGICS or magic in FAT_MAGICS:
            return "macho", _macho_ranges(source, size)
        if magic.startswith(b"MZ"):
            return "pe", []
    except (MachOError, struct.error, ValueError):
        return "unknown", []
    return "unknown", []


def binary_ranges(data):
    return binary_ranges_from_stream(io.BytesIO(data), len(data))


def resolve_address(ranges, offset, length=1):
    for segment in ranges:
        relative = offset - segment["file_offset"]
        if 0 <= relative and relative + length <= min(segment["size_bytes"], segment["virtual_size"]):
            return {"vaddr": hex(segment["vaddr"] + relative),
                    "architecture": segment["architecture"], "segment": segment["name"]}
    return {}
