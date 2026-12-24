"""Bounded static inspection of ELF members in Android APKs and AABs."""

import hashlib
import heapq
import io
import re
import stat
import struct
import time
from pathlib import PurePosixPath

import regex
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection, SymbolTableSection

from .artifact_search import _preview
from .package_redaction import mask_text

MAGIC = b"\x7fELF"
MAX_MEMBER = 256 * 1024 * 1024
MAX_SECTIONS = 100_000
MAX_SEGMENTS = 4096
MAX_SYMBOLS = 300_000
MAX_UNWIND = 32 * 1024 * 1024
MAX_STRING_MATCHES = 500_000
MACHINES = {3: "x86", 8: "mips", 40: "arm", 62: "x86_64", 183: "arm64", 243: "riscv"}
ELF_TYPES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
ABIS = {"armeabi", "armeabi-v7a", "arm64-v8a", "x86", "x86_64", "mips", "mips64", "riscv64"}
FUNC_TYPES = {"STT_FUNC", "STT_GNU_IFUNC", "STT_LOOS"}
ASCII = regex.compile(rb"[\x20-\x7e]+")
UTF16LE = regex.compile(rb"(?:[\x20-\x7e]\x00){2,}")
UTF16BE = regex.compile(rb"(?:\x00[\x20-\x7e]){2,}")


class ElfInspectionError(ValueError):
    pass


class AmbiguousElfMember(ElfInspectionError):
    def __init__(self, members):
        super().__init__("Multiple ELF members match; select a full archive path or ABI")
        self.members = members


def _regular(info):
    return not info.is_dir() and not stat.S_ISLNK(info.external_attr >> 16)


def _abi(path):
    parts = PurePosixPath(path).parts
    return next((parts[i + 1] for i, part in enumerate(parts[:-1]) if part == "lib" and parts[i + 1] in ABIS), None)


def _header(data):
    if len(data) < 16 or data[:4] != MAGIC or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ElfInspectionError("Invalid ELF identification")
    bits = 64 if data[4] == 2 else 32
    endian = "<" if data[5] == 1 else ">"
    layout = endian + ("HHIQQQIHHHHHH" if bits == 64 else "HHIIIIIHHHHHH")
    if len(data) < 16 + struct.calcsize(layout):
        raise ElfInspectionError("Truncated ELF header")
    fields = struct.unpack_from(layout, data, 16)
    if data[6] != 1 or fields[2] != 1 or fields[7] < 16 + struct.calcsize(layout):
        raise ElfInspectionError("Invalid ELF header version or size")
    machine = fields[1]
    architecture = MACHINES.get(machine, f"machine_{machine}")
    if machine in (8, 243):
        architecture += str(bits)
    return {"architecture": architecture, "machine": machine, "bits": bits,
            "byte_order": "little" if data[5] == 1 else "big",
            "elf_type": ELF_TYPES.get(fields[0], f"ET_{fields[0]}"), "entry_point": fields[3],
            "program_header_offset": fields[4], "section_header_offset": fields[5],
            "flags": fields[6], "header_size": fields[7], "program_header_entry_size": fields[8],
            "program_header_count": fields[9], "section_header_entry_size": fields[10],
            "section_header_count": fields[11]}


def list_members(archive, query="", abi=None, architecture=None, offset=0, limit=100, include_hashes=False):
    rows, warnings = [], []
    entries = sorted(archive.infolist(), key=lambda item: (item.filename, item.header_offset))
    for info in entries:
        if not _regular(info) or info.file_size < 4 or query.casefold() not in info.filename.casefold():
            continue
        member_abi = _abi(info.filename)
        if abi and member_abi != abi:
            continue
        try:
            with archive.open(info) as source:
                header = source.read(64)
            if not header.startswith(MAGIC):
                continue
            parsed = _header(header)
            if architecture and parsed["architecture"] != architecture:
                continue
            rows.append((info, {"member": info.filename, "abi": member_abi, "size_bytes": info.file_size,
                                "compressed_size_bytes": info.compress_size, **parsed}))
        except (ElfInspectionError, RuntimeError, OSError, ValueError) as exc:
            if len(warnings) < 50:
                warnings.append({"member": info.filename, "error": str(exc)[:300]})
    page = rows[offset:offset + limit]
    for info, row in page:
        if include_hashes:
            if info.file_size > MAX_MEMBER:
                row["hash_warning"] = "Member exceeds the 256 MiB inspection limit"
            else:
                with archive.open(info) as source:
                    row["sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
    end = offset + len(page)
    return {"total_matches": len(rows), "returned_count": len(page), "next_offset": end if end < len(rows) else None,
            "offset": offset, "results": [row for _, row in page], "warnings": warnings}


def resolve_member(archive, member, abi=None):
    if not member or member.startswith("/") or ".." in member.split("/"):
        raise ElfInspectionError("Use an archive-relative ELF path or a unique library basename")
    entries = [entry for entry in archive.infolist() if _regular(entry) and (not abi or _abi(entry.filename) == abi)]
    candidates = [entry for entry in entries if entry.filename == member]
    if not candidates and "/" not in member:
        candidates = [entry for entry in entries if PurePosixPath(entry.filename).name == member]
    matched = []
    for entry in candidates:
        with archive.open(entry) as source:
            if source.read(4) == MAGIC:
                matched.append(entry)
    if len(matched) > 1:
        raise AmbiguousElfMember([entry.filename for entry in matched[:100]])
    if not matched:
        raise KeyError(member)
    info = matched[0]
    if info.file_size > MAX_MEMBER:
        raise ElfInspectionError("ELF member exceeds the 256 MiB inspection limit")
    return info, archive.read(info)


def _permissions(flags):
    return "".join(character if flags & bit else "-" for character, bit in (("r", 4), ("w", 2), ("x", 1)))


def _section_flags(flags):
    return [label for bit, label in ((1, "write"), (2, "alloc"), (4, "exec"), (0x400, "tls"), (0x800, "compressed")) if flags & bit]


def _hex(value):
    return hex(value) if value is not None else None


class ElfImage:
    def __init__(self, data, member):
        self.data = data
        self.member = member
        self.header = _header(data)
        self.arch = self.header["architecture"]
        self.bits = self.header["bits"]
        self.elf = ELFFile(io.BytesIO(data))
        self.warnings = []
        self.segments = []
        self.sections = []
        self.section_objects = []
        self.dynamic = None
        self._symbols = None
        self._mapping = []
        self._symbol_coverage = {}
        self._unwind_coverage = {"unwind_sources": [], "unwind_boundary_count": 0}
        self._functions = {}
        phnum, shnum = self.elf.num_segments(), self.elf.num_sections()
        if phnum > MAX_SEGMENTS or shnum > MAX_SECTIONS:
            raise ElfInspectionError("ELF table exceeds inspection limit")
        for table, count, width, start, minimum in (
            ("program", phnum, self.header["program_header_entry_size"], self.header["program_header_offset"], 56 if self.bits == 64 else 32),
            ("section", shnum, self.header["section_header_entry_size"], self.header["section_header_offset"], 64 if self.bits == 64 else 40),
        ):
            if count and (width < minimum or start < self.header["header_size"] or start + width * count > len(data)):
                raise ElfInspectionError(f"Invalid ELF {table} header bounds")
        for index, segment in enumerate(self.elf.iter_segments()):
            offset, size = segment["p_offset"], segment["p_filesz"]
            memory_size, address, flags = segment["p_memsz"], segment["p_vaddr"], segment["p_flags"]
            if size and offset + size > len(data):
                raise ElfInspectionError("ELF segment extends outside file")
            if segment["p_type"] == "PT_LOAD" and size > memory_size:
                raise ElfInspectionError("ELF PT_LOAD file size exceeds memory size")
            self.segments.append({"index": index, "type": segment["p_type"], "offset": offset, "file_offset": hex(offset),
                                  "vaddr": address, "vaddr_hex": hex(address), "file_size": size, "memory_size": memory_size,
                                  "flags": flags, "permissions": _permissions(flags), "alignment": segment["p_align"]})
            if isinstance(segment, DynamicSegment):
                self.dynamic = segment
        self.loads = [segment for segment in self.segments if segment["type"] == "PT_LOAD"]
        self.image_base = min((segment["vaddr"] for segment in self.loads), default=None)
        for index, section in enumerate(self.elf.iter_sections()):
            size, offset, flags = section["sh_size"], section["sh_offset"], section["sh_flags"]
            backed = section["sh_type"] not in ("SHT_NOBITS", "SHT_NULL") and offset + size <= len(data)
            if size and section["sh_type"] not in ("SHT_NOBITS", "SHT_NULL") and not backed:
                raise ElfInspectionError("ELF section extends outside file")
            self.sections.append({"index": index, "name": section.name, "type": section["sh_type"],
                                  "address": section["sh_addr"], "address_hex": hex(section["sh_addr"]),
                                  "offset": offset, "file_offset": hex(offset), "size_bytes": size,
                                  "file_backed": backed, "flags": _section_flags(flags), "alignment": section["sh_addralign"]})
            self.section_objects.append(section)

    def location(self, address, executable=False):
        matches = [row for row in self.loads if (not executable or row["flags"] & 1)
                   and row["vaddr"] <= address < row["vaddr"] + row["file_size"]]
        if not matches:
            return None
        offsets = {row["offset"] + address - row["vaddr"] for row in matches}
        if len(offsets) != 1:
            raise ElfInspectionError("Virtual address maps to multiple file offsets")
        row = matches[0]
        return next(iter(offsets)), row

    def virtual_address(self, offset, length=1, executable=False):
        matches = [row for row in self.loads if (not executable or row["flags"] & 1)
                   and row["offset"] <= offset and offset + length <= row["offset"] + row["file_size"]]
        addresses = {row["vaddr"] + offset - row["offset"] for row in matches}
        return next(iter(addresses)) if len(addresses) == 1 else None

    def section_at(self, offset, length=1):
        candidates = [row for row in self.sections if row["file_backed"] and row["size_bytes"] and
                      row["offset"] <= offset and offset + length <= row["offset"] + row["size_bytes"]]
        return min(candidates, key=lambda row: row["size_bytes"]) if candidates else None

    def build_id(self):
        sources = [section for section in self.section_objects if isinstance(section, NoteSection)]
        sources.extend(segment for segment in self.elf.iter_segments() if segment["p_type"] == "PT_NOTE")
        for source in sources:
            try:
                for note in source.iter_notes():
                    if note["n_type"] == "NT_GNU_BUILD_ID" and note["n_name"] == "GNU":
                        value = note["n_desc"]
                        return value.hex() if isinstance(value, bytes) else str(value).lower()
            except Exception:
                self.warnings.append("Could not inspect ELF note data")
        return None

    def dynamic_tags(self):
        result = {"needed": [], "soname": None, "rpath": None, "runpath": None, "bind_now": False, "pie_flag": False}
        if not self.dynamic:
            return result
        for index, tag in enumerate(self.dynamic.iter_tags()):
            if index >= MAX_SECTIONS:
                self.warnings.append("Dynamic tag inspection limit reached")
                break
            kind, value = tag["d_tag"], tag["d_val"]
            if kind == "DT_NEEDED":
                result["needed"].append(mask_text(tag.needed))
            elif kind in ("DT_SONAME", "DT_RPATH", "DT_RUNPATH"):
                key = kind[3:].lower()
                result[key] = mask_text(getattr(tag, key))
            elif kind == "DT_BIND_NOW" or kind == "DT_FLAGS" and value & 8 or kind == "DT_FLAGS_1" and value & 1:
                result["bind_now"] = True
            if kind == "DT_FLAGS_1" and value & 0x08000000:
                result["pie_flag"] = True
        result["needed"] = sorted(set(result["needed"]))
        return result

    def symbols(self):
        if self._symbols is not None:
            return self._symbols
        tables = [(section.name, section) for section in self.section_objects if isinstance(section, SymbolTableSection)]
        if not any(name == ".dynsym" for name, _ in tables) and self.dynamic:
            tables.append(("PT_DYNAMIC", self.dynamic))
        rows, seen, tables_inspected = [], set(), []
        inspected = 0
        limited = False
        for name, table in tables:
            try:
                count = table.num_symbols()
                if count > MAX_SYMBOLS - inspected:
                    limited = True
                count = min(count, MAX_SYMBOLS - inspected)
                tables_inspected.append({"name": name, "symbols_inspected": count})
                for index in range(count):
                    symbol = table.get_symbol(index)
                    inspected += 1
                    raw = symbol.name
                    if not raw:
                        continue
                    sym_type, binding, visibility = symbol["st_info"]["type"], symbol["st_info"]["bind"], symbol["st_other"]["visibility"]
                    undefined = symbol["st_shndx"] == "SHN_UNDEF"
                    address = symbol["st_value"]
                    if self.arch == "arm" and re.fullmatch(r"\$(?:a|t|d)(?:\..*)?", raw):
                        self._mapping.append((address & ~1, raw[1]))
                        continue
                    mode = "thumb" if self.arch == "arm" and sym_type in FUNC_TYPES and address & 1 else None
                    if mode:
                        address &= ~1
                    key = (raw, None if undefined else address, sym_type, name)
                    if key in seen:
                        continue
                    seen.add(key)
                    exported = (not undefined and name in (".dynsym", "PT_DYNAMIC") and
                                binding in ("STB_GLOBAL", "STB_WEAK", "STB_GNU_UNIQUE") and
                                visibility in ("STV_DEFAULT", "STV_PROTECTED"))
                    rows.append({"name": raw, "address": None if undefined else address,
                                 "size": symbol["st_size"], "type": sym_type, "binding": binding,
                                 "visibility": visibility, "imported": undefined, "exported": exported,
                                 "source": name, "mode": mode, "section_index": symbol["st_shndx"]})
                if inspected >= MAX_SYMBOLS:
                    limited = True
                    break
            except Exception as exc:
                limited = True
                self.warnings.append(f"Could not inspect symbol table {name}: {type(exc).__name__}")
        self._mapping = sorted(set(self._mapping))
        self._symbols = rows
        self._symbol_coverage = {"tables": tables_inspected, "symbols_inspected": inspected, "incomplete": limited}
        return rows

    def _eh_frame_header(self):
        """Recover verified start addresses from the standard EH frame search table."""
        segment = next((row for row in self.segments if row["type"] == "PT_GNU_EH_FRAME"), None)
        if not segment or not 4 <= segment["file_size"] <= MAX_UNWIND:
            return []
        raw = self.data[segment["offset"]:segment["offset"] + segment["file_size"]]
        if raw[0] != 1:
            self.warnings.append("Unsupported EH frame header version")
            return []
        pos = 4
        endian = self.header["byte_order"]

        def value(encoding):
            nonlocal pos
            form = encoding & 0x0f
            relative = encoding & 0x70
            widths = {0: self.bits // 8, 2: 2, 3: 4, 4: 8, 10: 2, 11: 4, 12: 8}
            width = widths.get(form)
            if not width or relative not in (0, 0x10, 0x30) or encoding & 0x80 or pos + width > len(raw):
                raise ElfInspectionError("Unsupported or truncated EH frame index encoding")
            result = int.from_bytes(raw[pos:pos + width], endian, signed=form >= 10)
            if relative == 0x10:
                result += segment["vaddr"] + pos
            elif relative == 0x30:
                result += segment["vaddr"]
            pos += width
            return result

        entries = []
        try:
            value(raw[1])  # EH frame pointer
            count = value(raw[2])
            if count < 0 or count > MAX_SYMBOLS:
                raise ElfInspectionError("EH frame header entry count exceeds inspection limits")
            for _ in range(count):
                address = value(raw[3])
                fde = value(raw[3])
                if self.location(fde) is not None:
                    entries.append((address, 0, "eh_frame_header"))
        except ElfInspectionError as exc:
            self.warnings.append(str(exc))
        return entries

    def dart_snapshot_variant(self):
        names = {row["name"].lstrip("_") for row in self.symbols() if not row["imported"]}
        if {"kDartSnapshotData", "kDartSnapshotText"} <= names:
            return "unified"
        if {"kDartIsolateSnapshotData", "kDartIsolateSnapshotInstructions"} <= names:
            return "legacy"
        return None

    def dart_snapshot_ranges(self):
        names = {"kDartSnapshotText", "kDartIsolateSnapshotInstructions", "kDartVmSnapshotInstructions"}
        result = {}
        for row in self.symbols():
            if row["imported"] or row["name"].lstrip("_") not in names or row["size"] <= 0:
                continue
            address = row["address"]
            location = self.location(address, executable=True)
            if location and row["size"] <= location[1]["offset"] + location[1]["file_size"] - location[0]:
                result[(address, row["size"])] = {"name": row["name"], "address": address, "address_hex": hex(address),
                                                  "file_offset": location[0], "size": row["size"]}
        return sorted(result.values(), key=lambda item: item["address"])

    def _unwind(self):
        sources = []
        eh = self.elf.get_section_by_name(".eh_frame")
        if eh is not None:
            if eh["sh_size"] > MAX_UNWIND or eh["sh_flags"] & 0x800:
                self.warnings.append("EH frame exceeds inspection limits or is compressed")
            else:
                try:
                    raw = eh.data()
                    structs = DWARFStructs(little_endian=self.elf.little_endian, dwarf_format=32, address_size=self.bits // 8)
                    cfi = CallFrameInfo(io.BytesIO(raw), len(raw), eh["sh_addr"], structs, for_eh_frame=True)
                    for entry in cfi.get_entries():
                        if isinstance(entry, FDE):
                            sources.append((entry["initial_location"], entry["address_range"], "eh_frame"))
                            if len(sources) >= MAX_SYMBOLS:
                                self.warnings.append("Unwind function limit reached")
                                break
                except Exception as exc:
                    self.warnings.append(f"EH frame inspection incomplete: {type(exc).__name__}")
        if not sources:
            sources.extend(self._eh_frame_header())
        if self.arch == "arm":
            exidx = [row for row in self.sections if row["name"] == ".ARM.exidx" and row["file_backed"]]
            if not exidx:
                exidx = [{"offset": row["offset"], "size_bytes": row["file_size"], "address": row["vaddr"]}
                         for row in self.segments if row["type"] == "PT_ARM_EXIDX"]
            endian = "<" if self.elf.little_endian else ">"
            for row in exidx:
                if row["size_bytes"] > MAX_UNWIND or row["size_bytes"] % 8:
                    self.warnings.append("Invalid or oversized ARM unwind index")
                    continue
                for offset in range(0, row["size_bytes"], 8):
                    raw = struct.unpack_from(endian + "I", self.data, row["offset"] + offset)[0] & 0x7fffffff
                    relative = raw - 0x80000000 if raw & 0x40000000 else raw
                    sources.append((row["address"] + offset + relative, 0, "arm_exidx"))
                    if len(sources) >= MAX_SYMBOLS:
                        self.warnings.append("Unwind function limit reached")
                        break
        self._unwind_coverage = {"unwind_sources": sorted({source for _, _, source in sources}),
                                 "unwind_boundary_count": len(sources)}
        return sources

    def functions(self, include_unwind=True):
        if include_unwind in self._functions:
            return self._functions[include_unwind]
        groups = {}
        snapshot_ranges = self.dart_snapshot_ranges()
        snapshot_addresses = {row["address"]: row["size"] for row in snapshot_ranges}
        for symbol in self.symbols():
            if symbol["imported"] or symbol["type"] not in FUNC_TYPES:
                continue
            address = symbol["address"]
            if address in snapshot_addresses and symbol["name"].lstrip("_").startswith("kDart"):
                continue
            mapping = self.location(address, executable=True)
            if not mapping:
                continue
            group = groups.setdefault(address, {"symbols": [], "unwind": [], "sources": set()})
            group["symbols"].append(symbol)
            group["sources"].add(symbol["source"])
        if include_unwind:
            for address, size, source in self._unwind():
                if self.arch == "arm":
                    address &= ~1
                if not self.location(address, executable=True):
                    continue
                if address in snapshot_addresses and (size == snapshot_addresses[address] or size == 0):
                    continue
                if address not in groups and len(groups) >= MAX_SYMBOLS:
                    self.warnings.append("Function index limit reached")
                    break
                group = groups.setdefault(address, {"symbols": [], "unwind": [], "sources": set()})
                group["unwind"].append(size)
                group["sources"].add(source)
        entry = self.header["entry_point"]
        if entry:
            entry = entry & ~1 if self.arch == "arm" else entry
            if self.location(entry, executable=True):
                groups.setdefault(entry, {"symbols": [], "unwind": [], "sources": set()})["sources"].add("elf_entry")
        rows = []
        addresses = sorted(groups)
        for index, address in enumerate(addresses):
            group = groups[address]
            symbols = sorted(group["symbols"], key=lambda row: (not row["exported"], row["source"] != ".symtab", row["name"]))
            names = list(dict.fromkeys(item["name"] for item in symbols))
            file_offset, segment = self.location(address, executable=True)
            section = self.section_at(file_offset)
            max_size = segment["offset"] + segment["file_size"] - file_offset
            if section and "exec" in section["flags"]:
                max_size = min(max_size, section["offset"] + section["size_bytes"] - file_offset)
            declared = [item["size"] for item in symbols if 0 < item["size"] <= max_size]
            ranges = [size for size in group["unwind"] if 0 < size <= max_size]
            size, confidence = (min(declared), "symbol_size") if declared else (min(ranges), "unwind_range") if ranges else (None, "start_only")
            if size is None and "arm_exidx" in group["sources"] and index + 1 < len(addresses):
                distance = addresses[index + 1] - address
                if 0 < distance <= max_size:
                    size, confidence = distance, "next_function_boundary"
            mode = next((item["mode"] for item in symbols if item["mode"]), None)
            if self.arch == "arm" and symbols and mode is None:
                mode = "arm"
            exported = any(item["exported"] for item in symbols)
            rows.append({"name": names[0] if names else f"sub_{address:x}", "aliases": names[1:],
                         "address": address, "address_hex": hex(address), "file_offset": file_offset,
                         "file_offset_hex": hex(file_offset), "size": size, "range_confidence": confidence,
                         "name_source": "symbol_table" if names else "synthetic",
                         "sources": sorted(group["sources"]), "exported": exported, "imported": False,
                         "section": section["name"] if section else None, "mode": mode})
        self._functions[include_unwind] = rows
        return rows

    def imported_functions(self):
        imports = {}
        for item in self.symbols():
            if not item["imported"] or item["type"] not in FUNC_TYPES | {"STT_NOTYPE"}:
                continue
            row = imports.setdefault(item["name"], {"name": item["name"], "address": None, "address_hex": None,
                         "file_offset": None, "size": None, "name_source": "symbol_table", "imported": True,
                         "exported": False, "aliases": [], "sources": [], "type": item["type"],
                         "range_confidence": "undefined_import"})
            if item["source"] not in row["sources"]:
                row["sources"].append(item["source"])
        return sorted(imports.values(), key=lambda row: row["name"])

    def info(self):
        symbols = self.symbols()
        dynamic = self.dynamic_tags()
        stack = next((row for row in self.segments if row["type"] == "PT_GNU_STACK"), None)
        relro = any(row["type"] == "PT_GNU_RELRO" for row in self.segments)
        imports = sorted({row["name"] for row in symbols if row["imported"]})
        exports = sorted({row["name"] for row in symbols if row["exported"]})
        canary = [name for name in imports if name in ("__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local")]
        fortified = [name for name in imports if name.startswith("__") and name.endswith("_chk")]
        has_symtab = any(row["type"] == "SHT_SYMTAB" for row in self.sections)
        interpreter = any(row["type"] == "PT_INTERP" for row in self.segments)
        return {"member": self.member, "abi": _abi(self.member), "size_bytes": len(self.data),
                "sha256": hashlib.sha256(self.data).hexdigest(), **self.header,
                "program_header_count": len(self.segments), "section_header_count": len(self.sections),
                "build_id": self.build_id(), "image_base": self.image_base, "image_base_hex": _hex(self.image_base),
                "entry_point_hex": hex(self.header["entry_point"]), "segments": self.segments[:2000], "sections": self.sections[:2000],
                "segments_truncated": len(self.segments) > 2000, "sections_truncated": len(self.sections) > 2000,
                "stripped": not has_symtab, "has_symbol_table": has_symtab,
                "has_debug_info": self.elf.has_dwarf_info(strict=True), "dynamic": dynamic,
                "dart_snapshot_variant": self.dart_snapshot_variant(), "dart_snapshot_ranges": self.dart_snapshot_ranges(),
                "imports": [mask_text(name) for name in imports[:200]], "import_count": len(imports),
                "exports": [mask_text(name) for name in exports[:200]], "export_count": len(exports),
                "symbols_truncated": len(imports) > 200 or len(exports) > 200,
                "symbol_coverage": self._symbol_coverage,
                "hardening": {"relro": "full" if relro and dynamic["bind_now"] else "partial" if relro else "none",
                              "nx_stack": not bool(stack["flags"] & 1) if stack else None,
                              "pie": self.header["elf_type"] == "ET_DYN" if interpreter or dynamic["pie_flag"] else None,
                              "stack_canary_imports": canary, "fortify_imports": fortified[:100],
                              "writable_executable_segments": [row["index"] for row in self.loads if row["flags"] & 3 == 3]},
                "warnings": self.warnings}

    def function_page(self, query, kind, offset, limit, include_unwind):
        defined = self.functions(include_unwind) if kind != "imports" else []
        imports = self.imported_functions() if kind in ("imports", "all") else []
        rows = defined + imports
        if kind == "exports":
            rows = [row for row in rows if row["exported"]]
        needle = query.casefold()
        address_query = None
        if query:
            try:
                address_query = int(query, 0)
            except ValueError:
                pass
        filtered = [row for row in rows if not needle or needle in row["name"].casefold()
                    or any(needle in alias.casefold() for alias in row["aliases"])
                    or address_query is not None and address_query == row["address"]]
        page = [{**row, "name": mask_text(row["name"]), "aliases": [mask_text(alias) for alias in row["aliases"][:50]],
                 "aliases_truncated": len(row["aliases"]) > 50}
                for row in filtered[offset:offset + limit]]
        end = offset + len(page)
        return {"member": self.member, "architecture": self.arch, "kind": kind,
                "total_matches": len(filtered), "returned_count": len(page), "offset": offset,
                "next_offset": end if end < len(filtered) else None, "results": page,
                "defined_function_count": len(defined), "named_function_count": sum(row["name_source"] == "symbol_table" for row in defined),
                "synthetic_function_count": sum(row["name_source"] == "synthetic" for row in defined),
                "dart_snapshot_variant": self.dart_snapshot_variant(), "dart_snapshot_ranges": self.dart_snapshot_ranges(),
                "dart_function_tool": "list_flutter_functions" if self.dart_snapshot_variant() else None,
                "coverage": {**self._symbol_coverage, **self._unwind_coverage,
                             "scope": "available symbol table and unwind boundaries",
                             "unwind_requested": include_unwind and kind != "imports",
                             "warnings": self.warnings, "incomplete": self._symbol_coverage.get("incomplete", False) or bool(self.warnings)}}

    def disassemble(self, address, count, address_kind="virtual", runtime_base=None, mode="auto", name=None):
        import capstone

        named_function = None
        if name is not None:
            if address is not None or address_kind != "virtual":
                raise ElfInspectionError("Use either a function name or a virtual address")
            candidates = [row for row in self.functions() if name == row["name"] or name in row["aliases"]]
            if len(candidates) != 1:
                raise ElfInspectionError("Function name is missing or ambiguous; use its exact virtual address")
            named_function = candidates[0]
            address = named_function["address"]
        if address is None:
            raise ElfInspectionError("An address or function name is required")
        input_address = address
        if self.image_base is None:
            raise ElfInspectionError("ELF has no loadable image")
        if address_kind == "runtime":
            if runtime_base is None or address < runtime_base:
                raise ElfInspectionError("Runtime address requires a valid runtime_base")
            address = self.image_base + address - runtime_base
        elif address_kind == "image_offset":
            address += self.image_base
        elif address_kind == "file_offset":
            address = self.virtual_address(address, executable=True)
            if address is None:
                raise ElfInspectionError("File offset does not map uniquely to executable code")
        if not 0 <= address < 2 ** self.bits:
            raise ElfInspectionError("Address exceeds the ELF address width")
        thumb_bit = self.arch == "arm" and bool(address & 1)
        if thumb_bit:
            if address_kind == "file_offset":
                raise ElfInspectionError("ARM instruction file offsets must be halfword-aligned")
            address &= ~1
        if any(address == row["address"] for row in self.dart_snapshot_ranges()):
            raise ElfInspectionError("Address identifies the Dart AOT snapshot image header. Select an actual function address using list_flutter_functions.")
        location = self.location(address, executable=True)
        if location is None:
            raise ElfInspectionError("Address is outside file-backed executable PT_LOAD ranges")
        file_offset, segment = location
        section = self.section_at(file_offset)
        remaining = segment["offset"] + segment["file_size"] - file_offset
        warnings = []
        if section and "exec" in section["flags"]:
            remaining = min(remaining, section["offset"] + section["size_bytes"] - file_offset)
        elif self.sections:
            warnings.append("Address is in an executable segment without an executable section")
        symbols = self.functions(include_unwind=False)
        function_names = {row["address"]: row["name"] for row in symbols}
        endian = capstone.CS_MODE_LITTLE_ENDIAN if self.elf.little_endian else capstone.CS_MODE_BIG_ENDIAN
        mode_source = "elf_header"
        selected = self.arch
        alignment = 1
        if self.arch == "arm":
            mapping_start = section["address"] if section and "exec" in section["flags"] else segment["vaddr"]
            mapping = next((item for item in reversed(self._mapping) if mapping_start <= item[0] <= address), None)
            function = next((row for row in reversed(symbols) if row["address"] <= address
                             and (row["address"] == address or row["size"] and address < row["address"] + row["size"])), None)
            if mode != "auto":
                selected, mode_source = mode, "explicit"
            elif thumb_bit:
                selected, mode_source = "thumb", "address_bit"
            elif mapping and mapping[1] in ("a", "t"):
                selected, mode_source = ("arm" if mapping[1] == "a" else "thumb"), "mapping_symbol"
            elif mapping and mapping[1] == "d":
                raise ElfInspectionError("ARM mapping symbol identifies data; specify an explicit ARM or Thumb mode to inspect")
            elif function and function["mode"]:
                selected, mode_source = function["mode"], "function_symbol"
            else:
                selected, mode_source = "arm", "default"
                warnings.append("ARM/Thumb mode could not be determined from symbols; defaulted to ARM")
            if thumb_bit and selected != "thumb":
                raise ElfInspectionError("Odd ARM virtual address indicates Thumb mode")
            if selected not in ("arm", "thumb"):
                raise ElfInspectionError("ARM ELF supports arm or thumb instruction mode")
            architecture = capstone.CS_ARCH_ARM
            flags = capstone.CS_MODE_THUMB if selected == "thumb" else capstone.CS_MODE_ARM
            alignment = 2 if selected == "thumb" else 4
            next_mapping = next((item for item in self._mapping if item[0] > address), None)
            if next_mapping and next_mapping[1] != ("t" if selected == "thumb" else "a"):
                remaining = min(remaining, next_mapping[0] - address)
        else:
            if mode != "auto":
                raise ElfInspectionError("Instruction mode is only selectable on 32-bit ARM")
            if self.arch == "arm64":
                architecture, flags, alignment = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM, 4
            elif self.arch in ("x86", "x86_64"):
                architecture = capstone.CS_ARCH_X86
                flags = capstone.CS_MODE_64 if self.bits == 64 else capstone.CS_MODE_32
            elif self.arch.startswith("riscv"):
                architecture = capstone.CS_ARCH_RISCV
                flags = (capstone.CS_MODE_RISCV64 if self.bits == 64 else capstone.CS_MODE_RISCV32) | capstone.CS_MODE_RISCVC
                alignment = 2
            elif self.arch.startswith("mips"):
                architecture = capstone.CS_ARCH_MIPS
                flags = capstone.CS_MODE_MIPS64 if self.bits == 64 else capstone.CS_MODE_MIPS32
                alignment = 4
            else:
                raise ElfInspectionError(f"Disassembly is unavailable for ELF architecture {self.arch}")
        if address % alignment:
            raise ElfInspectionError(f"Instruction address must be aligned to {alignment} bytes")
        if remaining <= 0:
            raise ElfInspectionError("No executable bytes remain at this address")
        raw = self.data[file_offset:file_offset + min(remaining, count * 16)]
        engine = capstone.Cs(architecture, flags | endian)
        engine.detail = True
        instructions = []
        for instruction in engine.disasm(raw, address, count=count):
            offset = file_offset + instruction.address - address
            item = {"address": instruction.address, "address_hex": hex(instruction.address),
                    "file_offset": offset, "file_offset_hex": hex(offset), "size": instruction.size,
                    "bytes": bytes(instruction.bytes).hex(), "mnemonic": instruction.mnemonic, "operands": instruction.op_str}
            if instruction.group(capstone.CS_GRP_CALL) or instruction.group(capstone.CS_GRP_JUMP):
                item["control_flow"] = "call" if instruction.group(capstone.CS_GRP_CALL) else "branch"
                if instruction.operands and instruction.operands[-1].type == capstone.CS_OP_IMM:
                    target = instruction.operands[-1].imm
                    # Capstone expresses RISC-V branch immediates as PC-relative.
                    if self.arch.startswith("riscv"):
                        target += instruction.address
                    if target >= 0:
                        item["target_address"] = target
                        item["target_address_hex"] = hex(target)
                        lookup = target & ~1 if self.arch == "arm" else target
                        if lookup in function_names:
                            item["target_name"] = mask_text(function_names[lookup])
            instructions.append(item)
        consumed = sum(row["size"] for row in instructions)
        end = address + consumed
        if len(instructions) < count:
            warnings.append("Disassembly stopped at the mapped range boundary or an undecodable instruction")
        containing = next((row for row in reversed(symbols) if row["address"] <= address
                           and (row["address"] == address or row["size"] and address < row["address"] + row["size"])), None)
        return {"member": self.member, "architecture": self.arch, "mode": selected, "mode_source": mode_source,
                "input_address": input_address, "address_kind": address_kind, "address": address,
                "address_hex": hex(address), "file_offset": file_offset, "file_offset_hex": hex(file_offset),
                "section": section["name"] if section else None,
                "function": mask_text((named_function or containing)["name"]) if named_function or containing else None,
                "instruction_count": len(instructions), "requested_count": count, "instructions": instructions,
                "next_address": end if consumed and consumed < remaining else None,
                "truncated": len(instructions) < count, "warnings": warnings}

    def strings(self, query="", min_length=4, encoding="all", section=None, scope="all", offset=0, limit=100):
        if section:
            ranges = [row for row in self.sections if row["name"] == section and row["file_backed"]]
            if len(ranges) != 1:
                raise ElfInspectionError("Requested section is absent, ambiguous or has no file-backed bytes")
            start, stop = ranges[0]["offset"], ranges[0]["offset"] + ranges[0]["size_bytes"]
        else:
            start, stop = 0, len(self.data)
        data = self.data[start:stop]
        needle = query.casefold()
        deadline = time.monotonic() + 60
        patterns = {"ascii": ASCII, "utf16le": UTF16LE, "utf16be": UTF16BE}
        selected = list(patterns) if encoding == "all" else [encoding]
        inspected = total = 0
        page = []
        incomplete = False

        def hits(name):
            for match in patterns[name].finditer(data, timeout=max(0.01, deadline - time.monotonic())):
                start_offset, end_offset = match.span()
                stride = 1 if name == "ascii" else 2
                adjusted = False
                # Adjacent ASCII strings can contribute their terminating
                # character and NUL to an otherwise UTF-16-looking run.
                # Avoid reporting that overlapping ASCII tail as UTF-16.
                if name == "utf16le" and start_offset >= 3 and all(32 <= byte <= 126 for byte in data[start_offset - 3:start_offset]):
                    start_offset += 2
                    adjusted = True
                elif name == "utf16be" and end_offset + 3 <= len(data) and all(32 <= byte <= 126 for byte in data[end_offset:end_offset + 3]):
                    end_offset -= 2
                    adjusted = True
                if (end_offset - start_offset) // stride < min_length:
                    continue
                yield start_offset, end_offset, name, adjusted

        try:
            for local_start, local_end, name, adjusted in heapq.merge(*(hits(name) for name in selected)):
                inspected += 1
                if inspected > MAX_STRING_MATCHES or time.monotonic() >= deadline:
                    incomplete = True
                    break
                absolute = start + local_start
                byte_length = local_end - local_start
                address = self.virtual_address(absolute, byte_length)
                if scope == "loaded" and address is None:
                    continue
                raw = data[local_start:local_end]
                text = raw.decode("ascii" if name == "ascii" else "utf-16-le" if name == "utf16le" else "utf-16-be")
                if needle and needle not in text.casefold():
                    continue
                if offset <= total < offset + limit:
                    if name == "ascii":
                        value, _, masked = _preview(data, local_start, local_end, 0)
                    else:
                        decoded = text.encode()
                        value, _, masked = _preview(decoded, 0, len(decoded), 0)
                    section_meta = self.section_at(absolute, byte_length)
                    page.append({"value": value, "masked": masked, "encoding": name, "file_offset": absolute,
                                 "file_offset_hex": hex(absolute), "address": address, "address_hex": _hex(address),
                                 "length": len(text), "byte_length": byte_length,
                                 "section": section_meta["name"] if section_meta else None,
                                 "value_truncated": len(text) > 256, "boundary_adjusted": adjusted})
                total += 1
        except TimeoutError:
            incomplete = True
        end = offset + len(page)
        return {"member": self.member, "architecture": self.arch, "results": page,
                "total_matches": total, "total_matches_exact": not incomplete, "returned_count": len(page),
                "offset": offset, "next_offset": end if end < total else None, "truncated": incomplete or end < total,
                "coverage": {"scanned_file_range": {"start": start, "end": stop}, "candidates_examined": inspected,
                             "incomplete": incomplete, "scope": scope}}
