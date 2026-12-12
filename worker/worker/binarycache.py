"""Caches each IPA's already-sliced (single-arch) main binary to a writable
volume, so on-demand disassembly requests don't need to re-open/re-unzip the
whole IPA (which can be 100s of MB) for every function a user clicks."""

import mmap
import os
import shutil
import tempfile
from contextlib import contextmanager
from typing import BinaryIO

from .machoinfo import find_preferred_slice

BINARIES_DIR = os.environ.get("BINARIES_DIR", "/binaries")


def cache_path(ipa_id: str) -> str:
    return os.path.join(BINARIES_DIR, f"{ipa_id}.bin")


@contextmanager
def mapped_binary(ipa_id: str, source: BinaryIO):
    """Stream the executable into the cache volume and publish only a complete slice."""
    os.makedirs(BINARIES_DIR, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=BINARIES_DIR) as staging:
        path = os.path.join(staging, "binary")
        with open(path, "w+b") as output:
            shutil.copyfileobj(source, output, length=1024 * 1024)
            output.flush()
            with mmap.mmap(output.fileno(), 0, access=mmap.ACCESS_READ) as data:
                offset, size = find_preferred_slice(data)
                if offset < 0 or size <= 0 or offset + size > len(data):
                    raise ValueError("Invalid Mach-O slice bounds")
                if offset or size != len(data):
                    path = os.path.join(staging, "slice")
                    with open(path, "wb") as sliced, memoryview(data) as view:
                        sliced.write(view[offset:offset + size])
                yield data, offset, size
        os.replace(path, cache_path(ipa_id))


def load_binary_slice(ipa_id: str) -> bytes:
    with open(cache_path(ipa_id), "rb") as f:
        return f.read()


def has_cached_binary(ipa_id: str) -> bool:
    return os.path.isfile(cache_path(ipa_id))


def delete_cached_binary(ipa_id: str) -> None:
    if has_cached_binary(ipa_id):
        os.remove(cache_path(ipa_id))
