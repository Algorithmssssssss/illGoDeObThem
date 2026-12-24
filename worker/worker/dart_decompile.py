"""Render one Dart AOT function using the decoder bundled with the worker."""

import re
import subprocess

MAX_DART_BYTES = 512 * 1024
_BODY = re.compile(r"(?m)^([^/\s].*\{\n[\s\S]*?^})$")
_POOL_OFFSET = re.compile(r"pp\+0x([0-9a-f]+)", re.IGNORECASE)
_ADDRESS = re.compile(r"(?m)^//\s+(0x[0-9a-f]+):", re.IGNORECASE)


def _command(*args: str) -> str:
    return subprocess.run(
        ["dae", *args], capture_output=True, check=True, timeout=30,
        text=True, encoding="utf-8", errors="replace",
    ).stdout


def _pool_strings(binary: str, code: str) -> list[dict]:
    # DAE's pp+0x annotations identify exact byte offsets into its object
    # pool dump. Only attach string entries with matching offsets.
    offsets = {int(value, 16) for value in _POOL_OFFSET.findall(code)}
    if not offsets:
        return []
    try:
        rows = _command("pp", binary, "-n", "100000").splitlines()
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return []
    result = []
    for row in rows:
        fields = row.split("\t", 2)
        if len(fields) != 3 or not fields[0].startswith("0x") or not fields[2].startswith("String: "):
            continue
        try:
            offset = int(fields[0], 16)
        except ValueError:
            continue
        if offset in offsets:
            result.append({"pool_offset": fields[0], "value": fields[2].removeprefix("String: ")})
            if len(result) >= 100:
                break
    return result


def decompile_dart(binary: str, address: int) -> dict:
    try:
        selectors = {}
        for line in _command("functions", binary).splitlines():
            fields = line.split("\t")
            if len(fields) != 5 or not fields[0].startswith("0x"):
                continue
            entry, _, library, owner, name = fields
            pc = int(entry, 16)
            if pc != address:
                continue
            if name:
                selector = f"{owner}.{name}" if owner else name
                selectors.setdefault(f"{library}/{selector}" if library else selector, set()).add(pc)
        for selector, addresses in list(selectors.items())[:4]:
            try:
                rendered = _command("getmethod", binary, "--", selector)
            except subprocess.CalledProcessError:
                continue
            for block in rendered.split("// raw disassembly:\n")[1:]:
                first_pc = _ADDRESS.match(block)
                if first_pc and int(first_pc[1], 16) in addresses:
                    match = _BODY.search(block)
                    if match:
                        code = match[1]
                        if len(code.encode()) > MAX_DART_BYTES:
                            return {"dart_error": "Decompiled Dart exceeds the display size limit."}
                        return {"dart_code": code, "dart_error": None, "object_pool_strings": _pool_strings(binary, code)}
        return {"dart_error": "No Dart body could be recovered for this address."}
    except subprocess.TimeoutExpired:
        return {"dart_error": "Dart decompilation timed out."}
    except (OSError, ValueError, subprocess.CalledProcessError):
        return {"dart_error": "Dart decompilation is unavailable for this snapshot or architecture."}
