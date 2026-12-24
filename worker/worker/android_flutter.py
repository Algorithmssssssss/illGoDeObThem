"""Read Dart AOT instruction tables in Android libapp.so (APK or bundle module)."""

import os
import tempfile
import zipfile

import numpy as np
import r2pipe

from .dart_decompile import decompile_dart
from .dart_snapshot import index_snapshot_functions
from .flutter_names import recover_names
from .disasm import MAX_CALLERS, disassemble_function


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
                entries = index_snapshot_functions(data, snapshots, info["bits"])
                native = {s["vaddr"]: s["name"] for s in symbols if s.get("type") == "FUNC" and s.get("name")}
                for fn in entries:
                    if fn["address"] in native:
                        fn["name"] = native[fn["address"]]
                        fn["name_source"] = "native_symbol"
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
        result["dart_decoder_version"] = 2
        return result
