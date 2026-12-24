"""Standard ELF and Mach-O symbol tables and DWARF address/source mappings."""

import io
import posixpath
import struct
import zlib
from bisect import bisect_left

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection, NoteSection
from elftools.dwarf.dwarfinfo import DWARFInfo, DebugSectionDescriptor, DwarfConfig
from elftools.dwarf.descriptions import describe_form_class
from elftools.dwarf.ranges import BaseAddressEntry

from .macho import read_macho, THIN_MAGICS, FAT_MAGICS, MachOError
from .apple_debug_symbols import SymbolFormatError

DWARF_LIMIT = 256 * 1024 * 1024
DWARF_FIELDS = {
    "debug_info_sec": "__debug_info", "debug_aranges_sec": "__debug_aranges",
    "debug_abbrev_sec": "__debug_abbrev", "debug_frame_sec": "__debug_frame",
    "debug_str_sec": "__debug_str", "debug_loc_sec": "__debug_loc",
    "debug_ranges_sec": "__debug_ranges", "debug_line_sec": "__debug_line",
    "debug_pubtypes_sec": "__debug_pubtypes", "debug_pubnames_sec": "__debug_pubnames",
    "debug_addr_sec": "__debug_addr", "debug_str_offsets_sec": "__debug_str_offs",
    "debug_line_str_sec": "__debug_line_str", "debug_loclists_sec": "__debug_loclists",
    "debug_rnglists_sec": "__debug_rnglists", "debug_sup_sec": "__debug_sup",
    "debug_types_sec": "__debug_types",
}


def _decode(value):
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _section_name(raw):
    return raw.rstrip(b"\0").decode("ascii", "replace")


def macho_layout(data, image):
    offset, size = image["offset"], image["size_bytes"]
    endian, wide = THIN_MAGICS[data[offset:offset + 4]]
    header_size = 32 if wide else 28
    count, commands_size = struct.unpack_from(endian + "2I", data, offset + 16)
    position, end = offset + header_size, offset + header_size + commands_size
    sections = []
    symtab = function_starts = None
    for _ in range(count):
        command, command_size = struct.unpack_from(endian + "2I", data, position)
        if command_size < 8 or position + command_size > end:
            raise SymbolFormatError("Invalid Mach-O debug load command")
        if command in (1, 0x19):
            segment_size, section_size = (72, 80) if command == 0x19 else (56, 68)
            nsects = struct.unpack_from(endian + "I", data, position + (64 if command == 0x19 else 48))[0]
            if segment_size + nsects * section_size > command_size:
                raise SymbolFormatError("Invalid Mach-O debug section table")
            for index in range(nsects):
                start = position + segment_size + index * section_size
                section, segment = struct.unpack_from("16s16s", data, start)
                address, length, fileoff = struct.unpack_from(endian + ("QQI" if command == 0x19 else "III"), data, start + 32)
                flags = struct.unpack_from(endian + "I", data, start + (64 if command == 0x19 else 56))[0]
                sections.append({"name": _section_name(section), "segment": _section_name(segment),
                                 "address": address, "size": length, "offset": offset + fileoff,
                                 "file_backed": bool(fileoff) and fileoff + length <= size,
                                 "code": bool(flags & 0x80000400) or _section_name(section) in ("__text", "__stubs")})
        elif command == 2 and command_size >= 24:
            symtab = struct.unpack_from(endian + "4I", data, position + 8)
        elif command == 0x26 and command_size >= 16:
            function_starts = struct.unpack_from(endian + "2I", data, position + 8)
        position += command_size
    return sections, symtab, function_starts


def _macho_symbols(data, image, sections, symtab, function_starts):
    if not symtab:
        return []
    offset, size = image["offset"], image["size_bytes"]
    endian, wide = THIN_MAGICS[data[offset:offset + 4]]
    symoff, count, stroff, strsize = symtab
    width = 16 if wide else 12
    if symoff + count * width > size or stroff + strsize > size or count > 5_000_000:
        raise SymbolFormatError("Mach-O debug symbol table exceeds its slice")
    names = {}
    for index in range(count):
        strx, kind, section, _, address = struct.unpack_from(endian + ("IBBHQ" if wide else "IBBHI"),
                                                              data, offset + symoff + index * width)
        if kind & 0xe0 or kind & 0xe != 0xe or not 1 <= section <= len(sections) or strx >= strsize:
            continue
        sec = sections[section - 1]
        if not sec["code"] or not sec["address"] <= address < sec["address"] + sec["size"]:
            continue
        start = offset + stroff + strx
        stop = data.find(b"\0", start, min(offset + stroff + strsize, start + 16384))
        if stop > start:
            name = data[start:stop].decode("utf-8", "replace")
            if name.lstrip("_").startswith(("kDartSnapshot", "kDartVmSnapshot", "kDartIsolateSnapshot")):
                continue
            names.setdefault((section, address), []).append(name)
    starts = set()
    if function_starts and image["image_base"] is not None:
        loc, length = function_starts
        if loc + length <= size:
            position, end = offset + loc, offset + loc + length
            address = image["image_base"]
            while position < end:
                value, shift = 0, 0
                while position < end:
                    byte = data[position]
                    position += 1
                    value |= (byte & 127) << shift
                    if byte < 128:
                        break
                    shift += 7
                    if shift >= 64:
                        raise SymbolFormatError("Invalid Mach-O function-start delta")
                if not value:
                    break
                address += value
                starts.add(address)
    results = []
    for section_number, section in enumerate(sections, 1):
        if not section["code"]:
            continue
        end = section["address"] + section["size"]
        addresses = sorted({addr for number, addr in names if number == section_number}
                           | {addr for addr in starts if section["address"] <= addr < end})
        for address, following in zip(addresses, addresses[1:] + [end]):
            for name in names.get((section_number, address), []):
                results.append({"name": name, "address": address, "size": following - address,
                                "source": "macho_symbol_table",
                                "range_confidence": "function_starts" if address in starts else "estimated"})
    return results


def _macho_dwarf(data, image, sections):
    descriptors = {}
    total = 0
    for field, name in DWARF_FIELDS.items():
        section = next((sec for sec in sections if sec["name"] in (name, name.replace("__debug_", "__zdebug_")[:16])
                        and sec["segment"] == "__DWARF" and sec["file_backed"]), None)
        if section is None:
            continue
        size = section["size"]
        if size > DWARF_LIMIT or total + size > DWARF_LIMIT:
            raise SymbolFormatError("Mach-O DWARF sections exceed inspection size limit")
        raw = data[section["offset"]:section["offset"] + size]
        if section["name"].startswith("__zdebug_"):
            if raw[:4] != b"ZLIB" or len(raw) < 12:
                raise SymbolFormatError("Invalid compressed Mach-O DWARF section")
            decoded_size = int.from_bytes(raw[4:12], "big")
            if decoded_size > DWARF_LIMIT or total + decoded_size > DWARF_LIMIT:
                raise SymbolFormatError("Compressed DWARF section exceeds inspection size limit")
            decompressor = zlib.decompressobj()
            raw = decompressor.decompress(raw[12:], decoded_size + 1)
            if len(raw) != decoded_size or not decompressor.eof:
                raise SymbolFormatError("Truncated compressed DWARF section")
        total += len(raw)
        descriptors[field] = DebugSectionDescriptor(io.BytesIO(raw), name, section["offset"], len(raw), section["address"])
    if not descriptors.get("debug_info_sec") or not descriptors.get("debug_abbrev_sec"):
        return None
    config = DwarfConfig(image["byte_order"] == "little", image["architecture"], image["bits"] // 8)
    fields = {field: descriptors.get(field) for field in DWARF_FIELDS}
    fields.update(eh_frame_sec=None, gnu_debugaltlink_sec=None)
    return DWARFInfo(config, **fields)


def elf_metadata(data):
    elf = ELFFile(data if hasattr(data, "read") else io.BytesIO(data))
    build_id = None
    for section in elf.iter_sections():
        if isinstance(section, NoteSection):
            for note in section.iter_notes():
                if note["n_type"] == "NT_GNU_BUILD_ID" and note["n_name"] == "GNU":
                    value = note["n_desc"]
                    build_id = value.hex() if isinstance(value, bytes) else str(value).lower()
                    break
    machine = elf.get_machine_arch()
    arch = {"AArch64": "arm64", "ARM": "arm", "x64": "x86_64", "x86": "x86"}.get(machine, machine)
    bases = [segment["p_vaddr"] for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"]
    debuglink = elf.get_section_by_name(".gnu_debuglink")
    link = None
    if debuglink:
        raw = debuglink.data()
        end = raw.find(b"\0")
        crc_offset = (end + 4) & ~3
        if end > 0 and crc_offset + 4 <= len(raw):
            link = {"filename": _decode(raw[:end]), "crc32": int.from_bytes(raw[crc_offset:crc_offset + 4],
                                                                              "little" if elf.little_endian else "big")}
    return elf, {"architecture": arch, "bits": elf.elfclass, "build_id": build_id,
                 "image_base": min(bases) if bases else 0, "debuglink": link,
                 "elf_type": elf["e_type"], "has_dwarf": elf.has_dwarf_info(strict=True)}


def _elf_symbols(elf):
    results = {}
    for section in elf.iter_sections():
        if not isinstance(section, SymbolTableSection):
            continue
        for symbol in section.iter_symbols():
            if symbol["st_info"]["type"] not in ("STT_FUNC", "STT_GNU_IFUNC") or symbol["st_shndx"] == "SHN_UNDEF" or not symbol.name:
                continue
            if symbol.name.lstrip("_").startswith(("kDartSnapshot", "kDartVmSnapshot", "kDartIsolateSnapshot")):
                continue
            address = symbol["st_value"]
            if elf.get_machine_arch() == "ARM":
                address &= ~1
            results[(address, symbol.name)] = {"name": symbol.name, "address": address, "size": symbol["st_size"],
                                                "source": "elf_symbol_table", "range_confidence": "symbol_size"}
    return sorted(results.values(), key=lambda item: (item["address"], item["name"]))


def _attr(die, name, depth=0):
    if depth > 8:
        return None
    if name in die.attributes:
        return die.attributes[name]
    for reference in ("DW_AT_abstract_origin", "DW_AT_specification"):
        if reference in die.attributes:
            try:
                result = _attr(die.get_DIE_from_attribute(reference), name, depth + 1)
                if result is not None:
                    return result
            except (KeyError, ValueError, TypeError):
                continue
    return None


def _filename(program, file_index, comp_dir):
    header = program.header
    base = 0 if header.version >= 5 else 1
    index = file_index - base
    if not 0 <= index < len(header.file_entry):
        return None
    entry = header.file_entry[index]
    filename = _decode(entry.name)
    if filename.startswith("/"):
        return filename
    dir_index = entry.dir_index
    if header.version < 5 and dir_index == 0:
        directory = comp_dir
    elif 0 <= dir_index - base < len(header.include_directory):
        directory = _decode(header.include_directory[dir_index - base])
        if not directory.startswith("/") and comp_dir:
            directory = posixpath.join(comp_dir, directory)
    else:
        directory = comp_dir
    return posixpath.normpath(posixpath.join(directory, filename)) if directory else filename


def _die_ranges(die, dwarf, cu):
    attrs = die.attributes
    low, high = attrs.get("DW_AT_low_pc"), attrs.get("DW_AT_high_pc")
    if low is not None and high is not None:
        start = low.value
        end = high.value if high.form.startswith("DW_FORM_addr") or describe_form_class(high.form) == "address" else start + high.value
        if end > start:
            yield start, end
    elif "DW_AT_ranges" in attrs:
        ranges = dwarf.range_lists()
        if ranges is None:
            return
        base_attr = cu.get_top_DIE().attributes.get("DW_AT_low_pc")
        base = base_attr.value if base_attr is not None else 0
        for entry in ranges.get_range_list_at_offset(attrs["DW_AT_ranges"].value, cu):
            if isinstance(entry, BaseAddressEntry):
                base = entry.base_address
            else:
                start = entry.begin_offset if entry.is_absolute else base + entry.begin_offset
                end = entry.end_offset if entry.is_absolute else base + entry.end_offset
                if end > start:
                    yield start, end


def dwarf_records(dwarf, include_lines=False):
    """Yield named function ranges and source paths from DWARF."""
    if dwarf is None:
        return
    for cu in dwarf.iter_CUs():
        # pyelftools 0.32 translates DW_FORM_strx but omits its variable-length
        # parser and gives strx4 an eight-byte width. Apply the DWARF5 field
        # widths to this CU's parser before decoding Apple clang DIEs.
        if cu["version"] >= 5:
            cu.structs.Dwarf_dw_form.setdefault("DW_FORM_strx", cu.structs.the_Dwarf_uleb128)
            cu.structs.Dwarf_dw_form["DW_FORM_strx4"] = cu.structs.the_Dwarf_uint32
        top = cu.get_top_DIE()
        comp = top.attributes.get("DW_AT_comp_dir")
        comp_dir = _decode(comp.value) if comp else ""
        program = dwarf.line_program_for_CU(cu)
        if program:
            entries = program.header.file_entry
            for number in range(len(entries)):
                path = _filename(program, number + (0 if program.header.version >= 5 else 1), comp_dir)
                if path:
                    yield "path", path
            if include_lines:
                previous = None
                for entry in program.get_entries():
                    state = entry.state
                    if state is None:
                        continue
                    if previous is not None and previous.line and state.address > previous.address:
                        path = _filename(program, previous.file, comp_dir)
                        if path:
                            yield "line", {"file": path, "line": previous.line, "column": previous.column,
                                           "address": previous.address, "size": state.address - previous.address}
                    previous = None if state.end_sequence else state
        for die in cu.iter_DIEs():
            if die.tag not in ("DW_TAG_subprogram", "DW_TAG_inlined_subroutine"):
                continue
            name = _attr(die, "DW_AT_name") or _attr(die, "DW_AT_linkage_name")
            if name is None:
                continue
            for start, end in _die_ranges(die, dwarf, cu):
                item = {"name": _decode(name.value), "address": start, "size": end - start,
                        "source": "dwarf_inline" if die.tag == "DW_TAG_inlined_subroutine" else "dwarf"}
                if program:
                    file = _attr(die, "DW_AT_decl_file")
                    line = _attr(die, "DW_AT_decl_line")
                    path = _filename(program, file.value, comp_dir) if file else None
                    if path:
                        item["file"] = path
                    if line:
                        item["declaration_line"] = line.value
                yield "function", item


class NativeDebug:
    def __init__(self, data, architecture=None, slice_offset=None):
        self.warnings = []
        self.dwarf = None
        if data[:4] in THIN_MAGICS or data[:4] in FAT_MAGICS:
            self.format = "macho"
            images = read_macho(io.BytesIO(data), len(data))
            candidates = [image for image in images if (architecture is None or image["architecture"] == architecture)
                          and (slice_offset is None or image["offset"] == slice_offset)]
            if not candidates:
                raise SymbolFormatError("Requested Mach-O debug slice is absent")
            if len(candidates) > 1 and architecture is not None:
                raise SymbolFormatError("Multiple Mach-O debug slices match; specify slice_offset")
            image = min(candidates, key=lambda row: (row["architecture"] != "arm64", row["offset"]))
            self.metadata = {**image, "slice_offset": image["offset"]}
            sections, symtab, starts = macho_layout(data, image)
            self.symbols = _macho_symbols(data, image, sections, symtab, starts)
            try:
                self.dwarf = _macho_dwarf(data, image, sections)
            except (ValueError, zlib.error, struct.error) as exc:
                self.warnings.append(f"DWARF section inspection failed: {exc}")
        elif data.startswith(b"\x7fELF"):
            self.format = "elf"
            elf, self.metadata = elf_metadata(data)
            if architecture is not None and self.metadata["architecture"] != architecture:
                raise SymbolFormatError("Requested ELF architecture is absent")
            self.symbols = _elf_symbols(elf)
            if self.metadata["has_dwarf"]:
                try:
                    self.dwarf = elf.get_dwarf_info(follow_links=False)
                except Exception as exc:
                    self.warnings.append(f"ELF DWARF unavailable: {type(exc).__name__}")
        else:
            raise SymbolFormatError("Unsupported native debug binary")

    def records(self, include_lines=False):
        try:
            yield from dwarf_records(self.dwarf, include_lines)
        except Exception as exc:
            self.warnings.append(f"DWARF parsing incomplete: {type(exc).__name__}: {exc}")
        for symbol in self.symbols:
            yield "function", symbol

    def lookup(self, addresses):
        targets = sorted(set(addresses))
        resolved = {address: {} for address in targets}
        for kind, item in self.records(include_lines=True):
            if kind not in ("function", "line"):
                continue
            start, size = item["address"], item["size"]
            index = bisect_left(targets, start)
            while index < len(targets) and targets[index] < start + max(1, size):
                address = targets[index]
                previous = resolved[address].get(kind)
                if kind == "function":
                    rank = {"dwarf": 0, "dwarf_inline": 1, "elf_symbol_table": 2, "macho_symbol_table": 2}
                    replace = not previous or (rank[item["source"]], size) < (rank[previous["source"]], previous["size"])
                else:
                    replace = not previous or size < previous["size"]
                if replace:
                    resolved[address][kind] = item
                index += 1
        return resolved
