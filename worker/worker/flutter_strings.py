"""Read Dart's serialized string objects using the existing static decoder."""

import os
import subprocess
import tempfile
import zipfile

MAX_STRINGS = 100_000
MAX_BINARY = 512 * 1024 * 1024


def analyze_strings(storage_path, member, slice_offset, slice_size):
    with tempfile.TemporaryDirectory(dir=os.environ.get("EXTRACT_DIR", "/work")) as folder:
        binary = os.path.join(folder, "snapshot")
        with zipfile.ZipFile(storage_path) as archive:
            info = archive.getinfo(member)
            if not 0 <= slice_offset < info.file_size:
                raise ValueError("Selected Flutter slice is outside the archive member")
            size = slice_size if slice_size is not None else info.file_size
            if not 0 < size <= MAX_BINARY or slice_offset + size > info.file_size:
                raise ValueError("Flutter slice exceeds extraction bounds")
            with archive.open(info) as source, open(binary, "wb") as output:
                source.seek(slice_offset)
                while size:
                    chunk = source.read(min(size, 1024 * 1024))
                    if not chunk:
                        raise ValueError("Truncated Flutter slice")
                    output.write(chunk)
                    size -= len(chunk)
        result = subprocess.run(["dae", "strings", binary, "-n", str(MAX_STRINGS + 1)],
                                capture_output=True, timeout=90, text=True, encoding="utf-8", errors="replace")
        if result.returncode:
            raise ValueError("DART_STRINGS_UNAVAILABLE: the decoder could not read this snapshot")
        rows = []
        for line in result.stdout.splitlines():
            ref, separator, value = line.partition("\t")
            if separator and ref.startswith("0x"):
                rows.append({"object_ref": ref, "value": value})
        return {"strings": rows[:MAX_STRINGS], "truncated": len(rows) > MAX_STRINGS,
                "source": "dart_object_table"}
