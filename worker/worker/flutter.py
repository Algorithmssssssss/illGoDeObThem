"""Function boundaries for Flutter's iOS AOT image, in framework VM addresses."""

from .codesize import extract_function_starts
from .machoimage import MachOImage
from .symtab import extract_code_symbols


def text_range(data, offset: int = 0) -> tuple[int, int]:
    image = MachOImage(data, offset, parse_fixups=False)
    for segment in image.segments:
        for section in segment.sections:
            if segment.name in ("__TEXT", "__TEXT_EXEC") and section.sectname == "__text":
                return section.addr, section.addr + section.size
    raise ValueError("Missing Mach-O text section")


def flutter_functions(data, offset: int, native_range: tuple[int, int] | None) -> list[dict]:
    start, end = text_range(data, offset)
    if native_range and start < native_range[1] and native_range[0] < end:
        raise ValueError("Flutter and main executable addresses overlap")
    names = {s["address"]: s["name"] for s in extract_code_symbols(data, offset)}
    markers = {addr for addr, name in names.items() if name.endswith("SnapshotInstructions")}
    starts = extract_function_starts(MachOImage(data, offset, parse_fixups=False))
    boundaries = sorted(addr for addr in set(starts).union(names) if start <= addr < end)
    functions = []
    for addr, limit in zip(boundaries, boundaries[1:] + [end]):
        if addr in markers:
            continue
        functions.append({
            "address": addr,
            "name": names.get(addr, f"Flutter sub_{addr:x}"),
            "size": limit - addr,
            "source": "flutter",
        })
    if not functions:
        raise ValueError("No AOT function starts or code symbols found")
    return functions
