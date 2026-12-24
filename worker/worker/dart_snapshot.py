"""Static Dart AOT instruction table reader for legacy and unified snapshots."""

import struct


def _unsigned(data, pos):
    # Dart's serialized unsigned integers mark the final byte with its high bit.
    value = 0
    for shift in range(0, 64, 7):
        if pos >= len(data):
            raise ValueError("Truncated snapshot integer")
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte >= 128:
            return value, pos
    raise ValueError("Invalid snapshot integer")


def instruction_starts(snapshot, code_size, bits):
    if len(snapshot) < 53 or snapshot[:4] != b"\xf5\xf5\xdc\xdc":
        raise ValueError("Unrecognized Dart snapshot")
    length = struct.unpack_from("<Q", snapshot, 4)[0] + 4
    if not 53 <= length <= len(snapshot):
        raise ValueError("Invalid Dart snapshot length")
    pos = snapshot.find(b"\0", 52, min(length, 4096))
    if pos < 0:
        raise ValueError("Missing Dart snapshot feature string")
    pos += 1
    for _ in range(3):
        _, pos = _unsigned(snapshot, pos)
    code_count, pos = _unsigned(snapshot, pos)
    table_offset, pos = _unsigned(snapshot, pos)
    if not table_offset or pos > length:
        raise ValueError("Missing Dart AOT instructions table")

    # The clustered snapshot is followed by a 64-byte aligned data image.
    # Its OneByteString stores the fixed-size InstructionsTable::Data header
    # and entries with a text-image-relative PC and stack-map offset.
    image = (length + 63) & ~63
    table = image + table_offset + (16 if bits == 64 else 12)
    if table + 16 > len(snapshot):
        raise ValueError("Truncated Dart instructions table header")
    _, count, first_code, _ = struct.unpack_from("<4I", snapshot, table)
    if not count or count != first_code + code_count or table + 16 + count * 8 > len(snapshot):
        raise ValueError("Unsupported Dart instructions table layout")
    starts = []
    for index in range(count):
        pc = struct.unpack_from("<I", snapshot, table + 16 + index * 8)[0]
        if pc >= code_size or (starts and pc <= starts[-1]):
            raise ValueError("Invalid Dart instruction boundaries")
        starts.append(pc)
    return starts


def snapshot_pairs(symbols):
    """Normalize ELF/Mach-O spelling and give the unified pair precedence."""
    normalized = {name.removeprefix("sym.").lstrip("_"): symbol for name, symbol in symbols.items()}
    if "kDartSnapshotData" in normalized and "kDartSnapshotText" in normalized:
        return [("unified", normalized["kDartSnapshotData"], normalized["kDartSnapshotText"])]
    pairs = []
    for kind in ("Vm", "Isolate"):
        prefix = f"kDart{kind}Snapshot"
        ro, code = normalized.get(prefix + "Data"), normalized.get(prefix + "Instructions")
        if ro and code:
            pairs.append((kind.lower(), ro, code))
    if not any(kind == "isolate" for kind, _, _ in pairs):
        raise ValueError("NO_AOT_SYMBOLS: expected DartSnapshotData/Text or DartIsolateSnapshotData/Instructions; detected "
                         + ", ".join(sorted(symbols)))
    return pairs


def index_snapshot_functions(data, symbols, bits):
    functions = []
    for kind, ro, code in snapshot_pairs(symbols):
        start, size = ro["paddr"], ro["size"]
        if start < 0 or size <= 0 or start + size > len(data):
            raise ValueError("Dart snapshot data lies outside the binary")
        if code["paddr"] < 0 or code["size"] <= 0 or code["paddr"] + code["size"] > len(data):
            raise ValueError("Dart snapshot text lies outside the binary")
        starts = instruction_starts(data[start:start + size], code["size"], bits)
        label = "Flutter VM" if kind == "vm" else "Flutter"
        for pc, limit in zip(starts, starts[1:] + [code["size"]]):
            address = code["vaddr"] + pc
            functions.append({"address": address, "size": limit - pc, "name": f"{label} sub_{address:x}",
                              "source": "flutter", "size_source": "snapshot_table", "name_source": "placeholder",
                              "snapshot_kind": kind})
    return sorted(functions, key=lambda fn: fn["address"])
