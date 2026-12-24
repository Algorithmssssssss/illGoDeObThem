"""Resolve Dart snapshot names against the independently indexed code ranges."""

import logging
import subprocess
from bisect import bisect_right

log = logging.getLogger(__name__)


def _merge_names(entries: list[dict], rows: list[str]) -> None:
    by_address = {fn["address"]: fn for fn in entries}
    starts = sorted(by_address)
    names = {}
    for row in rows:
        fields = row.split("\t")
        if len(fields) != 5:
            continue
        raw_address, raw_size, library, owner, method = fields
        if not method or not raw_address.startswith("0x"):
            continue
        try:
            address, size = int(raw_address, 16), int(raw_size)
        except ValueError:
            continue
        if address not in by_address:
            # A checked and unchecked entry may share a body. Accept an interior
            # entry only when its reported end matches the indexed end exactly.
            index = bisect_right(starts, address) - 1
            if index < 0 or size <= 0:
                continue
            start = starts[index]
            if address + size != start + by_address[start]["size"]:
                continue
            address = start
        name = f"{owner}.{method}" if owner else method
        if library:
            name = f"{library}::{name}"
        names.setdefault(address, {})[name] = None

    for address, candidates in names.items():
        fn = by_address[address]
        primary, *aliases = candidates
        if fn["name"].startswith(("Flutter sub_", "Flutter VM sub_")):
            fn["name"] = primary
            fn["name_source"] = "dart_snapshot"
        else:
            aliases = [name for name in candidates if name != fn["name"]]
        if aliases:
            fn["aliases"] = aliases


def recover_names(binary: str, entries: list[dict]) -> None:
    """A missing or unsupported decoder must leave the address index usable."""
    try:
        result = subprocess.run(
            ["dae", "functions", binary], capture_output=True, timeout=90,
            text=True, encoding="utf-8", errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        log.warning("Dart name recovery unavailable: %s", exc)
        return
    if result.returncode:
        log.warning("Dart name recovery failed: %s", result.stderr[:300])
        return
    _merge_names(entries, result.stdout.splitlines())
