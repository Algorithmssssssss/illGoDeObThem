"""Function boundaries for Flutter's iOS AOT image, in framework VM addresses."""

import struct

from .codesize import extract_function_starts
from .dart_snapshot import index_snapshot_functions
from .machoimage import MachOImage
from .symtab import _find_symtab_command, extract_code_symbols


def text_range(data, offset: int = 0) -> tuple[int, int]:
    image = MachOImage(data, offset, parse_fixups=False)
    for segment in image.segments:
        for section in segment.sections:
            if segment.name in ("__TEXT", "__TEXT_EXEC") and section.sectname == "__text":
                return section.addr, section.addr + section.size
    raise ValueError("Missing Mach-O text section")


def snapshot_symbols(data, offset, image):
    location = _find_symtab_command(data, offset)
    if not location:
        return {}
    symoff, count, stroff, strsize = location
    if symoff + count * 16 > image.end or stroff + strsize > image.end:
        raise ValueError("Mach-O snapshot symbol table exceeds slice bounds")
    endian = "<" if data[offset:offset + 4] == b"\xcf\xfa\xed\xfe" else ">"
    sections = [section for segment in image.segments for section in segment.sections]
    symbols = {}
    for index in range(count):
        strx, kind, section_number, _, address = struct.unpack_from(endian + "IBBHQ", data, symoff + index * 16)
        if kind & 0xe0 or kind & 0xe != 0xe or not 1 <= section_number <= len(sections) or strx >= strsize:
            continue
        end = data.find(b"\0", stroff + strx, stroff + strsize)
        if end < 0:
            continue
        name = data[stroff + strx:end].decode("ascii", "replace")
        if not name.lstrip("_").startswith("kDart") or "Snapshot" not in name:
            continue
        section = sections[section_number - 1]
        if not section.addr <= address < section.addr + section.size:
            continue
        file_offset = image.vmaddr_to_fileoff(address)
        if file_offset is not None:
            symbols[name] = {"paddr": file_offset, "vaddr": address, "size": section.addr + section.size - address,
                             "section": section_number}
    # Mach-O symbols have no size field. Limit each symbol to the next
    # snapshot marker in its own section, otherwise use the section boundary.
    for symbol in symbols.values():
        next_addresses = [other["vaddr"] for other in symbols.values()
                          if other["section"] == symbol["section"] and other["vaddr"] > symbol["vaddr"]]
        if next_addresses:
            symbol["size"] = min(symbol["size"], min(next_addresses) - symbol["vaddr"])
    return symbols


def flutter_functions(data, offset: int, native_range: tuple[int, int] | None) -> list[dict]:
    start, end = text_range(data, offset)
    if native_range and start < native_range[1] and native_range[0] < end:
        raise ValueError("Flutter and main executable addresses overlap")
    image = MachOImage(data, offset, parse_fixups=False)
    names = {s["address"]: s["name"] for s in extract_code_symbols(data, offset)}
    markers = {addr for addr, name in names.items() if name.endswith(("SnapshotInstructions", "SnapshotText"))}
    try:
        functions = index_snapshot_functions(data, snapshot_symbols(data, offset, image), 64)
    except ValueError:
        # Preserve older Mach-O indexes whose Dart table is unavailable.
        starts = extract_function_starts(image)
        boundaries = sorted(addr for addr in set(starts).union(names) if start <= addr < end)
        functions = [
            {"address": addr, "name": names.get(addr, f"Flutter sub_{addr:x}"),
             "size": limit - addr, "source": "flutter",
             "size_source": "function_starts" if addr in starts else "named_symbols"}
            for addr, limit in zip(boundaries, boundaries[1:] + [end]) if addr not in markers
        ]
    else:
        for fn in functions:
            if fn["address"] in names and fn["address"] not in markers:
                fn.update(name=names[fn["address"]], name_source="native_symbol")
    if not functions:
        raise ValueError("No AOT function starts or code symbols found")
    return functions
