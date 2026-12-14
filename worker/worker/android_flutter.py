"""Read Dart AOT instruction tables in Android libapp.so (APK or bundle module)."""

import os
import struct
import tempfile
import zipfile

import numpy as np
import r2pipe

from .dart_decompile import decompile_dart
from .flutter_names import recover_names
from .disasm import MAX_CALLERS, disassemble_function


def _unsigned(data, pos):
    # Dart snapshot unsigned integers mark the final byte with the high bit.
    value = 0
    for shift in range(0, 64, 7):
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte >= 128:
            return value, pos
    raise ValueError("Invalid snapshot integer")


def _starts(snapshot: bytes, code_size: int, bits: int) -> list[int]:
    if not snapshot.startswith(b"\xf5\xf5\xdc\xdc"):
        raise ValueError("Unrecognized Dart snapshot")
    # Serialized header, version hash, then the null-terminated feature string.
    length = struct.unpack_from("<Q", snapshot, 4)[0] + 4
    pos = snapshot.index(b"\0", 52) + 1
    for _ in range(3):
        _, pos = _unsigned(snapshot, pos)
    code_count, pos = _unsigned(snapshot, pos)
    table_offset, _ = _unsigned(snapshot, pos)
    if not table_offset or length > len(snapshot):
        raise ValueError("Missing Dart AOT instructions table")

    # The read-only image begins on a maximum-object-alignment boundary.
    # InstructionsTable::Data is stored in a OneByteString object.
    image = (length + 63) & ~63
    table = image + table_offset + (16 if bits == 64 else 12)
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


def _index(data, symbols, bits):
    functions = []
    for kind in ("Vm", "Isolate"):
        prefix = f"_kDart{kind}Snapshot"
        ro = symbols.get(prefix + "Data")
        code = symbols.get(prefix + "Instructions")
        if not ro or not code:
            if kind == "Vm":
                continue
            raise ValueError("No Dart isolate AOT symbols found in libapp.so")
        start = ro["paddr"]
        snapshot = data[start:start + ro["size"]]
        starts = _starts(snapshot, code["size"], bits)
        for pc, limit in zip(starts, starts[1:] + [code["size"]]):
            addr = code["vaddr"] + pc
            label = "Flutter VM" if kind == "Vm" else "Flutter"
            functions.append({"address": addr, "size": limit - pc,
                              "name": f"{label} sub_{addr:x}", "source": "flutter"})
    return sorted(functions, key=lambda f: f["address"])


def _callers(code, base, target, arch, bits):
    if arch == "arm":
        words = np.frombuffer(code, dtype="<u4", count=len(code) // 4)
        if bits == 64:
            indices = np.flatnonzero(words >> 26 == 0b100101)
            offsets = (words[indices] << 6).view("<i4") >> 4
        else:
            indices = np.flatnonzero((words & 0x0F000000) == 0x0B000000)
            offsets = ((words[indices] << 8).view("<i4") >> 6).astype(np.int64) + 8
    elif arch == "x86":
        indices = np.flatnonzero(np.frombuffer(code, dtype="u1")[:-4] == 0xE8)
        displacements = np.ndarray((len(code) - 4,), dtype="<i4", buffer=code, offset=1, strides=(1,))
        offsets = displacements[indices].astype(np.int64) + 5
    else:
        return []
    addresses = base + indices * (4 if arch == "arm" else 1)
    return addresses[addresses + offsets == target][:MAX_CALLERS].tolist()


def analyze_library(path: str, member: str, address: int | None):
    with zipfile.ZipFile(path) as archive:
        if archive.getinfo(member).file_size > 512 * 1024 * 1024:
            raise ValueError("Flutter library exceeds the 512 MiB analysis limit")
        data = archive.read(member)
    if not data.startswith(b"\x7fELF"):
        raise ValueError("libapp.so is not an ELF library")
    with tempfile.TemporaryDirectory(dir=os.environ.get("EXTRACT_DIR", "/work")) as folder:
        binary = os.path.join(folder, "libapp.so")
        with open(binary, "wb") as output:
            output.write(data)
        r2 = r2pipe.open(binary, ["-2"])
        try:
            info = r2.cmdj("ij")["bin"]
            if address is None:
                symbols = r2.cmdj("isj")
                snapshots = {s["name"]: s for s in symbols if "Snapshot" in s["name"]}
                entries = _index(data, snapshots, info["bits"])
                native = {s["vaddr"]: s["name"] for s in symbols if s.get("type") == "FUNC" and s.get("name")}
                for fn in entries:
                    if fn["address"] in native:
                        fn["name"] = native[fn["address"]]
                if info["bits"] == 64:
                    recover_names(binary, entries)
                return entries
            text = next(section for section in r2.cmdj("iSj") if section["name"] == ".text")
        finally:
            r2.quit()
        if not text["vaddr"] <= address < text["vaddr"] + text["size"]:
            raise ValueError("Address outside libapp.so code")
        code = data[text["paddr"]:text["paddr"] + text["size"]]
        callers = _callers(code, text["vaddr"], address, info["arch"], info["bits"])
        result = disassemble_function(binary, address, data, callers=callers)
        result.update(decompile_dart(binary, address))
        return result
