"""Render one Dart AOT function using the decoder bundled with the worker."""

import re
import subprocess

MAX_DART_BYTES = 512 * 1024
_BODY = re.compile(r"(?m)^([^/\s].*\{\n[\s\S]*?^})$")
_ADDRESS = re.compile(r"(?m)^//\s+(0x[0-9a-f]+):", re.IGNORECASE)


def _command(*args: str) -> str:
    return subprocess.run(
        ["dae", *args], capture_output=True, check=True, timeout=30,
        text=True, encoding="utf-8", errors="replace",
    ).stdout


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
                        return {"dart_code": code, "dart_error": None}
        return {"dart_error": "No Dart body could be recovered for this address."}
    except subprocess.TimeoutExpired:
        return {"dart_error": "Dart decompilation timed out."}
    except (OSError, ValueError, subprocess.CalledProcessError):
        return {"dart_error": "Dart decompilation is unavailable for this snapshot or architecture."}
