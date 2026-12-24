"""Bounded reader for Apple CoreSymbolication .symbols cache files.

The outer header and version-7 record layout are documented by Radare2's
CoreSymbolication reader. Modern caches can have a variable-length index
between line records and the string pool; identify and validate the pool
using the section-name offsets instead of assuming its position.
"""

import bisect
import struct
import uuid

from .macho import architecture

MAGIC = b"\x02\xff\x01\xff"
CACHE_MAGIC = b"\x1a\x2b\xb2\xa1"
MAX_SYMBOL_FILE = 256 * 1024 * 1024
MAX_RECORDS = 5_000_000


class SymbolFormatError(ValueError):
    pass


def _cstring(data, start, end, limit=16384):
    if not 0 <= start < end <= len(data):
        raise SymbolFormatError("String offset outside symbol container")
    stop = data.find(b"\0", start, min(end, start + limit + 1))
    if stop < 0:
        raise SymbolFormatError("Unterminated symbol string")
    return data[start:stop].decode("utf-8", "replace")


def _section_label(name):
    return name == "MACH_HEADER" or (name.startswith("__") and " " in name)


def outer_metadata(data):
    if len(data) < 80 or data[:4] != MAGIC:
        raise SymbolFormatError("Not an Apple symbols container")
    version = struct.unpack_from("<I", data, 4)[0]
    if version != 1:
        raise SymbolFormatError(f"Unsupported Apple symbols wrapper version {version}")
    build_uuid = str(uuid.UUID(bytes=data[24:40])).upper()
    cpu, subtype, count, path_length = struct.unpack_from("<4I", data, 64)
    segment_start = 80 + path_length
    if count > 128 or path_length > 65536 or segment_start + count * 32 > len(data):
        raise SymbolFormatError("Invalid symbols metadata bounds")
    path = data[80:segment_start].split(b"\0", 1)[0].decode("utf-8", "replace")
    segments = []
    for index in range(count):
        name, address, size = struct.unpack_from("<16sQQ", data, segment_start + index * 32)
        segments.append({"name": name.rstrip(b"\0").decode("ascii", "replace"), "address": address, "size": size})
    return {"uuid": build_uuid, "architecture": architecture(cpu, subtype), "cpu_type": cpu,
            "cpu_subtype": subtype, "bits": 64 if cpu & 0x01000000 else 32,
            "original_binary_path": path, "segments": segments,
            "metadata_end": segment_start + count * 32}


class AppleSymbolCache:
    def __init__(self, data):
        if len(data) > MAX_SYMBOL_FILE:
            raise SymbolFormatError("Apple symbol container exceeds inspection size limit")
        self.data = data
        self.metadata = outer_metadata(data)
        expected = self.metadata["metadata_end"]
        wrapper = None
        for offset in (expected, expected - 8, expected + 8):
            if offset >= 80 and data[offset:offset + 4] == CACHE_MAGIC and data[offset + 8:offset + 12] == CACHE_MAGIC:
                wrapper = offset
                break
        if wrapper is None or wrapper + 16 + 88 > len(data):
            raise SymbolFormatError("CoreSymbolication cache marker is absent or truncated")
        self.base = wrapper + 16
        header = struct.unpack_from("<13I16s5I", data, self.base)
        version, size, n_segments, self.n_sections, self.n_symbols, self.n_lined, self.n_lines = header[:7]
        self.version = version
        self.end = self.base + size
        if version not in (1, 7):
            raise SymbolFormatError(f"Unsupported CoreSymbolication cache version {version}")
        if size < 88 or self.end > len(data):
            raise SymbolFormatError("CoreSymbolication cache size exceeds container")
        if str(uuid.UUID(bytes=header[13])).upper() != self.metadata["uuid"] or header[14] != self.metadata["cpu_type"]:
            raise SymbolFormatError("Cache and wrapper build identities disagree")
        if n_segments > 128 or self.n_sections > 4096 or self.n_symbols + self.n_lined + self.n_lines > MAX_RECORDS:
            raise SymbolFormatError("CoreSymbolication record counts exceed inspection limits")
        segment_start = self.base + 88 + (8 if header[-1] else 0)
        self.section_start = segment_start + n_segments * 32
        self.section_size = 24 if self.metadata["bits"] == 64 else 16
        self.symbol_start = self.section_start + self.n_sections * self.section_size
        self.lined_start = self.symbol_start + self.n_symbols * 24
        self.line_start = self.lined_start + self.n_lined * 36
        self.line_end = self.line_start + self.n_lines * 20
        if self.line_end > self.end or not self.n_sections:
            raise SymbolFormatError("CoreSymbolication record tables exceed container")
        outer = {segment["name"]: segment for segment in self.metadata["segments"]}
        self.segments = []
        for index in range(n_segments):
            address, length, name = struct.unpack_from("<QQ16s", data, segment_start + index * 32)
            name = name.rstrip(b"\0").decode("ascii", "replace")
            target = outer.get(name)
            if target and name != "__PAGEZERO" and length:
                self.segments.append((address, min(length, target["size"]), target["address"], name))
        self.sections = []
        row_format = "<QQQ" if self.section_size == 24 else "<4I"
        for index in range(self.n_sections):
            origin = self.section_start + index * self.section_size
            address, length, string_offset, *_ = struct.unpack_from(row_format, data, origin)
            self.sections.append((address, length, string_offset, origin))
        self.relative_pool = self.sections[0][2] == 0
        self.string_pool = self._find_pool() if self.relative_pool else None
        self._string_cache = {}
        self.section_names = [self.string(row[2], row[3]) for row in self.sections]
        if not all(_section_label(name) for name in self.section_names):
            raise SymbolFormatError("CoreSymbolication section names failed validation")
        self.code_ranges = [(row[0], row[0] + row[1]) for row, name in zip(self.sections, self.section_names)
                            if "__text" in name or "__stubs" in name or "__stub_helper" in name]
        if not self.code_ranges:
            self.code_ranges = [(start, start + size) for start, size, _, name in self.segments if name in ("__TEXT", "__TEXT_EXEC")]

    def _find_pool(self):
        # A pool-relative first section is MACH_HEADER on current caches. Its
        # location follows the symbol and line tables, but the index length
        # differs across dSYM versions and builds. Validate the complete
        # section-name table before accepting any candidate.
        start = self.line_end
        for _ in range(64):
            candidate = self.data.find(b"MACH_HEADER\0", start, self.end)
            if candidate < 0:
                break
            try:
                names = [_cstring(self.data, candidate + row[2], self.end, 256) for row in self.sections]
                if names[0] == "MACH_HEADER" and all(_section_label(name) for name in names):
                    return candidate
            except SymbolFormatError:
                pass
            start = candidate + 1
        raise SymbolFormatError("Could not validate the CoreSymbolication string pool")

    def string(self, offset, origin):
        start = (self.string_pool if self.relative_pool else origin) + offset
        if self.relative_pool and start < self.string_pool:
            raise SymbolFormatError("Invalid pool-relative string offset")
        if start not in self._string_cache:
            self._string_cache[start] = _cstring(self.data, start, self.end)
        return self._string_cache[start]

    def virtual(self, offset):
        for start, size, address, _ in self.segments:
            if start <= offset < start + size:
                return address + offset - start
        return None

    def physical(self, address):
        for start, size, virtual, _ in self.segments:
            if virtual <= address < virtual + size:
                return start + address - virtual
        return None

    def is_code(self, address, size=1):
        return any(start <= address and address + max(1, size) <= stop for start, stop in self.code_ranges)

    def names(self, include_lined=True):
        for start, count, width, fmt, lined in (
            (self.symbol_start, self.n_symbols, 24, "<6I", False),
            (self.lined_start, self.n_lined if include_lined else 0, 36, "<9I", True),
        ):
            for index, row in enumerate(struct.iter_unpack(fmt, memoryview(self.data)[start:start + count * width])):
                origin = start + index * width
                offset, size = row[:2]
                if not self.is_code(offset, size):
                    continue
                try:
                    name = self.string(row[3], origin)
                    if not name:
                        name = self.string(row[4], origin)
                    address = self.virtual(offset)
                    if not name or address is None:
                        continue
                    item = {"name": name, "address": address, "size": size,
                            "source": "apple_symbols_lined" if lined else "apple_symbols"}
                    if lined and row[7]:
                        item.update(file=self.string(row[6], origin), line=row[7], column=row[8])
                    yield item
                except SymbolFormatError:
                    # A malformed record cannot establish an address/name mapping.
                    continue

    def source_paths(self):
        paths = set()
        for start, count, width, fmt, index in (
            (self.lined_start, self.n_lined, 36, "<9I", 6),
            (self.line_start, self.n_lines, 20, "<5I", 2),
        ):
            if self.relative_pool:
                offsets = {row[index] for row in struct.iter_unpack(fmt, memoryview(self.data)[start:start + count * width])}
                for offset in offsets:
                    try:
                        path = self.string(offset, start)
                        if path:
                            paths.add(path)
                    except SymbolFormatError:
                        continue
            else:
                for number, row in enumerate(struct.iter_unpack(fmt, memoryview(self.data)[start:start + count * width])):
                    try:
                        path = self.string(row[index], start + number * width)
                        if path:
                            paths.add(path)
                    except SymbolFormatError:
                        continue
        return paths

    def lookup(self, addresses):
        # Work with the cache's physical code offsets and resolve requested
        # addresses during a single pass over each fixed-width table.
        targets = sorted((physical, address) for address in set(addresses)
                         if (physical := self.physical(address)) is not None and self.is_code(physical))
        offsets = [target[0] for target in targets]
        resolved = {address: {} for address in addresses}
        if not targets:
            return resolved

        def matching(start, size):
            index = bisect.bisect_left(offsets, start)
            stop = start + max(1, size)
            while index < len(targets) and offsets[index] < stop:
                yield targets[index]
                index += 1

        for start, count, width, fmt, lined in (
            (self.symbol_start, self.n_symbols, 24, "<6I", False),
            (self.lined_start, self.n_lined, 36, "<9I", True),
        ):
            for index, row in enumerate(struct.iter_unpack(fmt, memoryview(self.data)[start:start + count * width])):
                physical, size = row[:2]
                for _, address in matching(physical, size):
                    if not self.is_code(physical, size):
                        continue
                    previous = resolved[address].get("function")
                    # The plain NList symbol identifies the containing function.
                    # Lined/inlined symbols are only a fallback for missing names.
                    if previous and (previous["source"] == "apple_symbols" and lined
                                     or previous["source"] == ("apple_symbols_lined" if lined else "apple_symbols")
                                     and previous["size"] <= size):
                        continue
                    try:
                        name = self.string(row[3], start + index * width) or self.string(row[4], start + index * width)
                        virtual = self.virtual(physical)
                        if not name or virtual is None:
                            continue
                        item = {"name": name, "address": virtual, "size": size,
                                "source": "apple_symbols_lined" if lined else "apple_symbols"}
                        if lined and row[7]:
                            item.update(file=self.string(row[6], start + index * width), line=row[7], column=row[8])
                        resolved[address]["function"] = item
                    except SymbolFormatError:
                        continue
        for index, row in enumerate(struct.iter_unpack("<5I", memoryview(self.data)[self.line_start:self.line_end])):
            physical, size, file_offset, line, column = row
            if not line or not size:
                continue
            for _, address in matching(physical, size):
                previous = resolved[address].get("line")
                if previous and previous["size"] <= size:
                    continue
                try:
                    path = self.string(file_offset, self.line_start + index * 20)
                    if path:
                        resolved[address]["line"] = {"file": path, "line": line, "column": column, "size": size,
                                                     "address": self.virtual(physical)}
                except SymbolFormatError:
                    continue
        return resolved
