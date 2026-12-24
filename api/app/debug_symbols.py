"""Archive-wide debug artifact inventory, exposure and build-matched symbolication."""

import io
import json
import re
import stat
import struct
import uuid
import zipfile
import zlib
from fnmatch import fnmatchcase

from .apple_debug_symbols import AppleSymbolCache, MAGIC, MAX_SYMBOL_FILE, SymbolFormatError, outer_metadata
from .macho import FAT_MAGICS, THIN_MAGICS, MachOError, read_macho, resolve_member
from .native_debug_symbols import NativeDebug, elf_metadata
from .package_redaction import mask_text

SOURCE_SUFFIX = re.compile(r"\.(?:dart|swift|m|mm|h|hpp|c|cc|cpp|cxx|java|kt|kts|rs|go|s|asm|py|js|ts)$", re.I)
SECURITY_NAME = re.compile(r"cipher|encrypt|decrypt|keystore|keychain|private.?key|public.?key|pin(?:ning|cipher|ned)|"
                           r"seal(?:ed|ing)|tls|openssl|certificate|credential|password|secret|sign(?:ature|er|ing)|auth(?:entication|orization)?",
                           re.I)
HOME = re.compile(r"^(?:/Users/[^/]+|/home/[^/]+|[A-Za-z]:[/\\]Users[/\\][^/\\]+)")
ARCHIVE = re.compile(r"^.*?\.xcarchive(?=/|$)", re.I)
MAX_SUMMARY_BYTES = 512 * 1024 * 1024
MAX_INVENTORY_ENTRIES = 100_000


def _regular(info):
    return not info.is_dir() and not stat.S_ISLNK(info.external_attr >> 16)


def _read(archive, path):
    matches = [info for info in archive.infolist() if info.filename == path]
    if not matches:
        raise KeyError(path)
    if len(matches) != 1 or not _regular(matches[0]):
        raise SymbolFormatError("Debug artifact must be one exact regular archive member")
    if matches[0].file_size > MAX_SYMBOL_FILE:
        raise SymbolFormatError("Debug artifact exceeds 256 MiB inspection limit")
    return archive.read(matches[0])


def _path_format(path):
    lower = path.lower()
    if lower.endswith(".symbols"):
        return "apple_symbols"
    if ".dsym/" in lower and "/dwarf/" in lower:
        return "macho_dsym"
    if lower.endswith(".bcsymbolmap"):
        return "bcsymbolmap"
    if lower.endswith(".map"):
        return "linker_or_source_map"
    if lower.endswith(".sym"):
        return "text_symbols"
    if lower.endswith((".debug", ".dbg", ".dwarf", ".dwo", ".dwp")):
        return "native_debug"
    return None


def _has_macho_dwarf(stream, image):
    base = image["offset"]
    stream.seek(base)
    header = stream.read(32 if image["bits"] == 64 else 28)
    endian = "<" if image["byte_order"] == "little" else ">"
    count, size = struct.unpack_from(endian + "2I", header, 16)
    commands = stream.read(size)
    position = 0
    for _ in range(count):
        command, length = struct.unpack_from(endian + "2I", commands, position)
        if command in (1, 0x19) and commands[position + 8:position + 24].rstrip(b"\0") == b"__DWARF":
            return True
        position += length
    return False


def inventory(archive, include_embedded=True):
    rows, warnings = [], []
    infos = archive.infolist()
    if len(infos) > MAX_INVENTORY_ENTRIES:
        warnings.append("Archive entry inspection limit reached.")
    for info in infos[:MAX_INVENTORY_ENTRIES]:
        if not _regular(info):
            continue
        path = info.filename
        detected = _path_format(path)
        if not detected and not include_embedded:
            continue
        if not detected and info.file_size < 4:
            continue
        row = {"path": path, "size_bytes": info.file_size, "format": detected, "identities": []}
        try:
            with archive.open(info) as stream:
                magic = stream.read(4)
                stream.seek(0)
                if magic == MAGIC:
                    meta = outer_metadata(stream.read(80 + 65536 + 128 * 32))
                    row.update(format="apple_symbols", uuid=meta["uuid"], architecture=meta["architecture"],
                               original_binary_path=meta["original_binary_path"],
                               identities=[{"uuid": meta["uuid"], "architecture": meta["architecture"]}])
                elif magic in THIN_MAGICS or magic in FAT_MAGICS:
                    images = read_macho(stream, info.file_size)
                    embedded = any(_has_macho_dwarf(stream, image) for image in images)
                    if not detected and not embedded:
                        continue
                    row.update(format="macho_dsym" if detected == "macho_dsym" else "macho_dwarf",
                               identities=[{"uuid": image["uuid"], "architecture": image["architecture"],
                                            "slice_offset": image["offset"]} for image in images])
                    if len(images) == 1:
                        row.update(uuid=images[0]["uuid"], architecture=images[0]["architecture"])
                elif magic == b"\x7fELF":
                    _, metadata = elf_metadata(stream)
                    if not detected and not metadata["has_dwarf"]:
                        continue
                    row.update(format="elf_dwarf", build_id=metadata["build_id"], architecture=metadata["architecture"],
                               identities=[{"build_id": metadata["build_id"], "architecture": metadata["architecture"]}])
                elif not detected:
                    continue
                elif detected == "apple_symbols":
                    row["warning"] = "Unrecognized Apple symbol container magic"
        except (ValueError, OSError, RuntimeError, struct.error, zipfile.BadZipFile) as exc:
            if not detected:
                continue
            row["warning"] = str(exc)[:500]
        except Exception as exc:
            if not detected:
                continue
            row["warning"] = f"Could not inspect debug file: {type(exc).__name__}"
        rows.append(row)
    return sorted(rows, key=lambda row: row["path"]), warnings


def classify_path(path):
    normalized = path.replace("\\", "/")
    lower = normalized.casefold()
    if "/.pub-cache/" in lower or lower.startswith(".pub-cache/") or "/node_modules/" in lower or "/pods/" in lower:
        return "third_party"
    if (lower.startswith(("third_party/dart/sdk/", "lib/ui/", "dart:", "/system/library/", "/usr/include/"))
            or re.search(r"/flutter/packages/(?:flutter(?:_[^/]+)?|integration_test)/", lower) or "/flutter/engine/" in lower or "/flutter/bin/cache/" in lower
            or "/dart-sdk/" in lower or "/third_party/dart/" in lower or "/xcode.app/" in lower):
        return "sdk"
    if "/third_party/" in lower or lower.startswith(("third_party/", "external/", "package:")):
        return "third_party"
    if "/.dart_tool/" in lower or lower.startswith((".dart_tool/", "build/")) or "/generated/" in lower:
        return "generated"
    if SOURCE_SUFFIX.search(normalized) and (lower.startswith("lib/") or "/lib/" in lower or HOME.match(normalized)
                                             or lower.startswith(("src/", "source/", "ios/", "android/"))):
        return "project"
    return "other"


def _class_name(name):
    objective_c = re.match(r"^[+-]\[([^ ]+) ", name)
    if objective_c:
        return objective_c[1]
    # Dart/Swift symbol spellings with a capitalized class component.
    match = re.search(r"(?:^|[.: ])(_?[A-Z][A-Za-z0-9_$]*)\.[A-Za-z_$<>]", name)
    return match[1] if match else None


def _text_inventory(data, format):
    text = data.decode("utf-8", "replace")
    paths, names = set(), []
    if format == "linker_or_source_map" and text.lstrip().startswith("{"):
        try:
            source_map = json.loads(text)
            if isinstance(source_map, dict):
                paths.update(path for path in source_map.get("sources", []) if isinstance(path, str))
                names.extend({"name": mask_text(name), "address": None, "size": None, "source": "source_map_name"}
                             for name in source_map.get("names", []) if isinstance(name, str))
                return paths, names
        except (ValueError, TypeError, RecursionError):
            pass
    if format == "bcsymbolmap":
        for line in text.splitlines():
            if line and not line.startswith("BCSymbolMap Version"):
                names.append({"name": line[:16384], "address": None, "size": None, "source": "bcsymbolmap"})
    else:
        for line in text.splitlines():
            match = re.match(r"\s*(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(?:\[\s*\d+\]\s+)?(.+)$", line)
            if match:
                names.append({"name": match[3], "address": int(match[1], 16), "size": int(match[2], 16), "source": "linker_map"})
            elif line.startswith("FILE "):
                parts = line.split(" ", 2)
                if len(parts) == 3:
                    paths.add(parts[2])
            elif line.startswith("FUNC "):
                parts = line.split()
                if len(parts) > 4:
                    try:
                        start = 2 if parts[1] == "m" else 1
                        names.append({"name": " ".join(parts[start + 3:]), "address": int(parts[start], 16),
                                      "size": int(parts[start + 1], 16), "source": "breakpad"})
                    except (ValueError, IndexError):
                        pass
            elif SOURCE_SUFFIX.search(line.strip()) and len(line) <= 16384:
                paths.add(line.strip())
    return paths, names


def _heuristic_inventory(data):
    # Fallback for an unfamiliar binary symbol container. These are strings
    # only; no function or source address association is asserted.
    paths, names = set(), []
    for match in re.finditer(rb"[\x20-\x7e]{4,}", data):
        if match.end() - match.start() > 16384:
            continue
        text = match.group().decode("ascii")
        if SOURCE_SUFFIX.search(text) and ("/" in text or "\\" in text):
            paths.add(text)
        elif SECURITY_NAME.search(text) and re.fullmatch(r"[A-Za-z0-9_.$<>: +()\-/]+", text):
            names.append({"name": mask_text(text), "address": None, "size": None, "source": "unverified_string"})
    return paths, names


def inspect(data, path, architecture=None, slice_offset=None):
    warnings = []
    format = _path_format(path) or "native_debug"
    meta = {}
    if data.startswith(MAGIC):
        try:
            cache = AppleSymbolCache(data)
            meta = cache.metadata
            return {"format": "apple_symbols", "metadata": meta, "paths": cache.source_paths(),
                    "functions": cache.names(), "record_count": cache.n_symbols + cache.n_lined,
                    "primary_symbol_count": cache.n_symbols, "lined_symbol_count": cache.n_lined,
                    "lookup": cache.lookup,
                    "line_count": cache.n_lines, "address_mapping_supported": True, "warnings": warnings}
        except SymbolFormatError as exc:
            warnings.append(str(exc))
            try:
                meta = outer_metadata(data)
            except SymbolFormatError:
                pass
    elif data[:4] in THIN_MAGICS or data[:4] in FAT_MAGICS or data.startswith(b"\x7fELF"):
        native = NativeDebug(data, architecture, slice_offset)
        paths = set()
        functions = []
        for kind, item in native.records():
            if kind == "path":
                paths.add(item)
            elif kind == "function":
                functions.append(item)
                if item.get("file"):
                    paths.add(item["file"])
        return {"format": "macho_dwarf" if native.format == "macho" else "elf_dwarf", "metadata": native.metadata,
                "paths": paths, "functions": iter(functions), "record_count": len(functions),
                "line_count": None, "address_mapping_supported": True, "warnings": native.warnings}
    elif format in ("bcsymbolmap", "linker_or_source_map", "text_symbols"):
        paths, names = _text_inventory(data, format)
        return {"format": format, "metadata": {}, "paths": paths, "functions": iter(names),
                "record_count": len(names), "line_count": None, "address_mapping_supported": False, "warnings": warnings}
    paths, names = _heuristic_inventory(data)
    warnings.append("Only unverified strings were recovered; no address mapping is asserted.")
    return {"format": format, "metadata": meta, "paths": paths, "functions": iter(names),
            "record_count": len(names), "line_count": None, "address_mapping_supported": False, "warnings": warnings}


def _security_rank(name):
    # Strong cryptographic names take precedence over generic framework auth
    # or signer names in a bounded exposure summary.
    return (0 if re.search(r"cipher|seal(?:ed|ing)|keystore|keychain|pin(?:ning|cipher|ned)|encrypt|decrypt", name, re.I) else 1,
            0 if _class_name(name) else 1, name.casefold())


def _path_groups(paths):
    groups = {key: [] for key in ("project", "third_party", "sdk", "generated", "other")}
    for path in sorted(set(paths)):
        if SOURCE_SUFFIX.search(path):
            groups[classify_path(path)].append(path)
    return groups


def _exposure_paths(paths, metadata):
    original = metadata.get("original_binary_path") or ""
    candidates = set(paths)
    if original:
        candidates.add(original)
    homes = {match.group() for path in candidates if (match := HOME.match(path))}
    archives = {match.group() for path in candidates if (match := ARCHIVE.match(path))}
    return sorted(homes), sorted(archives)


def parse_artifact(data, path, query="", offset=0, limit=200, architecture=None, slice_offset=None):
    result = inspect(data, path, architecture, slice_offset)
    groups = _path_groups(result["paths"])
    homes, archives = _exposure_paths(result["paths"], result["metadata"])
    needle = query.casefold()
    classes = set()
    security = set()
    seen = set()
    functions = []
    matches = 0
    for item in result["functions"]:
        key = (item.get("address"), item["name"])
        if key in seen:
            continue
        seen.add(key)
        name = item["name"]
        class_name = _class_name(name)
        if class_name:
            classes.add(class_name)
        if SECURITY_NAME.search(name):
            security.add(name)
        if needle and needle not in name.casefold() and needle not in hex(item.get("address") or 0) and needle not in (item.get("file") or "").casefold():
            continue
        if offset <= matches < offset + limit:
            functions.append(item)
        matches += 1
    def filter_names(values):
        return [value for value in values if not needle or needle in value.casefold()]
    arrays = {"source_paths": sorted(set().union(*groups.values())), "project_paths": groups["project"],
              "third_party_paths": groups["third_party"], "sdk_paths": groups["sdk"], "generated_paths": groups["generated"],
              "home_paths": homes, "archive_paths": archives, "classes": sorted(classes),
              "security_symbols": sorted(security, key=_security_rank)}
    counts = {key: len(values) for key, values in arrays.items()}
    page_arrays = {key: filter_names(values) for key, values in arrays.items()}
    max_matches = max([matches, *(len(values) for values in page_arrays.values())])
    metadata = result["metadata"]
    return {"path": path, "format": result["format"], "build_uuid": metadata.get("uuid"),
            "build_id": metadata.get("build_id"), "architecture": metadata.get("architecture"),
            "original_binary_path": metadata.get("original_binary_path"),
            "symbol_count": result["record_count"], "unique_code_symbol_count": len(seen),
            "primary_symbol_count": result.get("primary_symbol_count"), "lined_symbol_count": result.get("lined_symbol_count"),
            "line_record_count": result["line_count"], "address_mapping_supported": result["address_mapping_supported"],
            "functions": functions, "function_matches": matches, "counts": counts,
            **{key: values[offset:offset + limit] for key, values in page_arrays.items()},
            "project_dart_path_count": sum(path.endswith(".dart") for path in groups["project"]),
            "offset": offset, "limit": limit, "next_offset": offset + limit if offset + limit < max_matches else None,
            "truncated": offset + limit < max_matches, "warnings": result["warnings"]}


def summarize(archive, include_embedded=True):
    files, warnings = inventory(archive, include_embedded)
    all_paths = set()
    all_homes, all_archives, all_security, all_project_security = set(), set(), set(), set()
    summaries, skipped = [], []
    scanned_bytes = 0
    for row in files:
        path = row["path"]
        if row["size_bytes"] > MAX_SYMBOL_FILE or scanned_bytes + row["size_bytes"] > MAX_SUMMARY_BYTES:
            skipped.append({"path": path, "reason": "debug-exposure inspection size limit"})
            continue
        try:
            data = _read(archive, path)
            scanned_bytes += len(data)
            result = inspect(data, path)
            groups = _path_groups(result["paths"])
            homes, archives = _exposure_paths(result["paths"], result["metadata"])
            security, project_security, candidate_rows = set(), set(), {}
            for item in result["functions"]:
                name = item["name"]
                if not SECURITY_NAME.search(name):
                    continue
                security.add(name)
                if item.get("file") and classify_path(item["file"]) == "project":
                    project_security.add(name)
                if item.get("address") is not None and item.get("size") and name not in candidate_rows:
                    candidate_rows[name] = item
            if groups["project"] and result.get("lookup"):
                # Plain symbols do not necessarily have line data at their entry.
                # Sample addresses within verified ranges to prioritize names
                # actually associated with project source files.
                probes = {}
                for name in sorted(candidate_rows, key=_security_rank)[:2000]:
                    item = candidate_rows[name]
                    for delta in (0, item["size"] // 2, item["size"] * 3 // 4, item["size"] - 1):
                        probes.setdefault(item["address"] + delta, set()).add(name)
                mapped = result["lookup"](list(probes))
                for address, match in mapped.items():
                    line = match.get("line")
                    if line and classify_path(line["file"]) == "project":
                        project_security.update(probes[address])
            all_paths.update(result["paths"])
            all_homes.update(homes)
            all_archives.update(archives)
            all_security.update(security)
            all_project_security.update(project_security)
            summaries.append({**row, "symbol_count": result["record_count"], "line_record_count": result["line_count"],
                              "primary_symbol_count": result.get("primary_symbol_count"), "lined_symbol_count": result.get("lined_symbol_count"),
                              "source_path_count": sum(len(values) for values in groups.values()),
                              "project_path_count": len(groups["project"]),
                              "project_dart_path_count": sum(path.endswith(".dart") for path in groups["project"]),
                              "third_party_path_count": len(groups["third_party"]), "sdk_path_count": len(groups["sdk"]),
                              "security_symbol_count": len(security), "project_security_symbol_count": len(project_security),
                              "project_security_symbols": sorted(project_security, key=_security_rank)[:100],
                              "security_symbols": sorted(security, key=lambda name: (name not in project_security, _security_rank(name)))[:100],
                              "home_paths": homes, "archive_paths": archives,
                              "address_mapping_supported": result["address_mapping_supported"], "warnings": result["warnings"]})
        except (ValueError, OSError, RuntimeError, struct.error, zipfile.BadZipFile) as exc:
            skipped.append({"path": path, "reason": str(exc)[:500]})
        except Exception as exc:
            skipped.append({"path": path, "reason": f"Could not parse debug artifact: {type(exc).__name__}"})
    groups = _path_groups(all_paths)
    return {"file_count": len(files), "size_bytes": sum(row["size_bytes"] for row in files),
            "scanned_file_count": len(summaries), "scanned_bytes": scanned_bytes,
            "source_path_count": sum(len(values) for values in groups.values()),
            "project_path_count": len(groups["project"]), "project_dart_path_count": sum(path.endswith(".dart") for path in groups["project"]),
            "third_party_path_count": len(groups["third_party"]), "sdk_path_count": len(groups["sdk"]),
            "generated_path_count": len(groups["generated"]), "project_paths": groups["project"][:300],
            "home_paths": sorted(all_homes), "archive_paths": sorted(all_archives),
            "security_symbol_count": len(all_security), "project_security_symbol_count": len(all_project_security),
            "project_security_symbols": sorted(all_project_security, key=_security_rank)[:200],
            "security_symbols": sorted(all_security, key=lambda name: (name not in all_project_security, _security_rank(name)))[:200],
            "potential_debug_information_disclosure": bool(files and (all_paths or all_archives or all_security)),
            "files": summaries[:200], "file_details_truncated": len(summaries) > 200,
            "skipped": skipped[:100], "skipped_count": len(skipped),
            "warnings": warnings, "truncated": bool(skipped or len(summaries) > 200 or warnings)}


class SymbolIdentityError(SymbolFormatError):
    pass


def _native_identity(archive, path, architecture=None, slice_offset=None):
    data = _read(archive, path)
    if data[:4] in THIN_MAGICS or data[:4] in FAT_MAGICS:
        images = read_macho(io.BytesIO(data), len(data))
        found = [row for row in images if (architecture is None or row["architecture"] == architecture)
                 and (slice_offset is None or row["offset"] == slice_offset)]
        if not found:
            raise SymbolIdentityError("Requested native binary architecture or slice is absent")
        if len(found) > 1 and architecture:
            raise SymbolIdentityError("Multiple slices match; specify slice_offset")
        image = min(found, key=lambda row: (row["architecture"] != "arm64", row["offset"]))
        return data, {**image, "slice_offset": image["offset"], "format": "macho"}
    if data.startswith(b"\x7fELF"):
        _, meta = elf_metadata(data)
        if architecture is not None and meta["architecture"] != architecture:
            raise SymbolIdentityError("Requested ELF architecture is absent")
        if slice_offset not in (None, 0):
            raise SymbolIdentityError("ELF binaries do not have Mach-O slice offsets")
        if meta["elf_type"] == "ET_REL":
            raise SymbolIdentityError("Relocatable ELF objects require a linked image for virtual-address symbolication")
        return data, {**meta, "slice_offset": 0, "format": "elf"}
    raise SymbolFormatError("Selected member is not a Mach-O or ELF binary")


def _find_member(archive, platform, build_uuid, build_id, architecture):
    candidates = []
    for info in archive.infolist():
        if not _regular(info) or _path_format(info.filename) or info.file_size < 4:
            continue
        # Android packages contain many resources; native ELF members normally use lib/*.so.
        if platform == "android" and not info.filename.endswith(".so"):
            continue
        try:
            with archive.open(info) as stream:
                magic = stream.read(4)
                stream.seek(0)
                if platform == "ios" and (magic in THIN_MAGICS or magic in FAT_MAGICS):
                    for image in read_macho(stream, info.file_size):
                        if image["uuid"] == build_uuid and (not architecture or image["architecture"] == architecture):
                            candidates.append((info.filename, image["architecture"], image["offset"]))
                elif platform == "android" and magic == b"\x7fELF":
                    _, metadata = elf_metadata(stream)
                    if metadata["build_id"] == build_id and (not architecture or metadata["architecture"] == architecture):
                        candidates.append((info.filename, metadata["architecture"], 0))
        except Exception:
            continue
    if len(candidates) > 1:
        raise SymbolIdentityError("Multiple native members have this build identity; specify an exact member and architecture")
    return candidates[0] if candidates else None


def _debug_identity(archive, path, architecture=None):
    data = _read(archive, path)
    if data.startswith(MAGIC):
        cache = AppleSymbolCache(data)
        if architecture and cache.metadata["architecture"] != architecture:
            raise SymbolIdentityError("Selected Apple symbols architecture does not match the native image")
        text = next((segment for segment in cache.metadata["segments"] if segment["name"] == "__TEXT"), {})
        return cache, {**cache.metadata, "image_base": text.get("address", 0), "format": "apple_symbols"}
    native = NativeDebug(data, architecture)
    return native, {**native.metadata, "format": native.format}


def _identity_matches(binary_meta, debug_meta, debug_data=None, debug_path=None):
    if binary_meta["architecture"] != debug_meta["architecture"]:
        return False
    if binary_meta["format"] == "macho":
        return bool(binary_meta.get("uuid") and binary_meta["uuid"] == debug_meta.get("uuid"))
    if binary_meta.get("build_id") and debug_meta.get("build_id"):
        return binary_meta["build_id"] == debug_meta["build_id"]
    link = binary_meta.get("debuglink")
    if link and debug_data is not None and debug_path:
        return (debug_path.rsplit("/", 1)[-1] == link["filename"]
                and zlib.crc32(debug_data) & 0xffffffff == link["crc32"])
    return False


def symbolicate_addresses(archive, platform, addresses, member=None, architecture=None, slice_offset=None,
                         symbol_path=None, build_uuid=None, build_id=None, address_kind="virtual", runtime_base=None):
    warnings = []
    if build_uuid:
        build_uuid = str(uuid.UUID(build_uuid)).upper()
    if build_id:
        build_id = build_id.lower()
    requested_build_id = build_id
    explicit_debug = None
    if symbol_path:
        explicit_debug, debug_meta = _debug_identity(archive, symbol_path, architecture)
        inferred_uuid, inferred_build = debug_meta.get("uuid"), debug_meta.get("build_id")
        if build_uuid and inferred_uuid != build_uuid or build_id and inferred_build != build_id:
            raise SymbolIdentityError("Requested build identity does not match the selected debug artifact")
        build_uuid = build_uuid or inferred_uuid
        build_id = build_id or inferred_build
        architecture = architecture or debug_meta.get("architecture")
    if not member and (build_uuid or build_id):
        found = _find_member(archive, platform, build_uuid, build_id, architecture)
        if found:
            member, architecture, slice_offset = found
        elif not explicit_debug:
            raise SymbolIdentityError("No native member matches the requested build identity")
    if not member and not explicit_debug:
        if platform == "ios":
            member = resolve_member(archive, None)[0].filename
        else:
            candidates = sorted(info.filename for info in archive.infolist() if _regular(info) and info.filename.endswith(".so"))
            if len(candidates) != 1:
                raise SymbolIdentityError("Specify an exact Android native library member")
            member = candidates[0]
    if member and platform == "ios":
        member = resolve_member(archive, member)[0].filename

    symbol_reader = explicit_debug
    if not member:
        binary_meta = debug_meta
        identity_status = "symbol_file_only"
    else:
        binary_data, binary_meta = _native_identity(archive, member, architecture, slice_offset)
        if build_uuid and binary_meta.get("uuid") != build_uuid or requested_build_id and binary_meta.get("build_id") != requested_build_id:
            raise SymbolIdentityError("Selected member does not match the requested build identity")
        if explicit_debug:
            if not _identity_matches(binary_meta, debug_meta, _read(archive, symbol_path), symbol_path):
                raise SymbolIdentityError("Debug symbol build identity or architecture does not match the selected binary")
            identity_status = "uuid_matched" if binary_meta["format"] == "macho" else "build_id_or_debuglink_matched"
        else:
            files, inventory_warnings = inventory(archive, include_embedded=False)
            warnings.extend(inventory_warnings)
            matches = []
            for row in files:
                if row["path"] == member:
                    continue
                for identity in row["identities"]:
                    if identity["architecture"] != binary_meta["architecture"]:
                        continue
                    if binary_meta["format"] == "macho" and binary_meta.get("uuid") and identity.get("uuid") == binary_meta["uuid"]:
                        matches.append(row)
                    elif binary_meta["format"] == "elf" and binary_meta.get("build_id") and identity.get("build_id") == binary_meta["build_id"]:
                        matches.append(row)
                link = binary_meta.get("debuglink")
                if binary_meta["format"] == "elf" and link and row["path"].rsplit("/", 1)[-1] == link["filename"] and row not in matches:
                    matches.append(row)
            matches.sort(key=lambda row: (row["format"] != "macho_dsym", row["format"] != "apple_symbols", row["path"]))
            if len(matches) > 1:
                warnings.append("Multiple debug artifact candidates share the build identity; select symbol_path to choose explicitly.")
            for row in matches:
                try:
                    candidate, meta = _debug_identity(archive, row["path"], binary_meta["architecture"])
                    if _identity_matches(binary_meta, meta, _read(archive, row["path"]), row["path"]):
                        symbol_reader, debug_meta, symbol_path = candidate, meta, row["path"]
                        break
                except Exception as exc:
                    warnings.append(f"Could not use {row['path']}: {str(exc)[:200]}")
            if symbol_reader is None:
                symbol_reader = NativeDebug(binary_data, binary_meta["architecture"], binary_meta["slice_offset"])
                debug_meta, symbol_path = binary_meta, member
                identity_status = "embedded"
            else:
                identity_status = "uuid_matched" if binary_meta["format"] == "macho" else "build_id_or_debuglink_matched"

    image_base = binary_meta.get("image_base") or 0
    if address_kind == "runtime" and runtime_base is None:
        raise SymbolFormatError("Runtime addresses require runtime_base (the image load address)")
    static = []
    for address in addresses:
        normalized = address if address_kind == "virtual" else image_base + address if address_kind == "image_offset" else image_base + address - runtime_base
        if normalized < 0 or normalized >= 2**64 or (address_kind == "runtime" and address < runtime_base):
            raise SymbolFormatError("Address lies outside the selected image address range")
        if binary_meta.get("architecture") == "arm" and normalized & 1:
            normalized &= ~1
        static.append(normalized)
    mapped = symbol_reader.lookup(static)
    results = []
    for initial, address in zip(addresses, static):
        match = mapped.get(address, {})
        function, location = match.get("function"), match.get("line")
        results.append({"input_address": initial, "address": address, "address_hex": hex(address),
                        "status": "symbolicated" if function and location else "function" if function else "source_line" if location else "unresolved",
                        "function": function, "function_name": function.get("name") if function else None,
                        "function_offset": address - function["address"] if function else None,
                        "file": location.get("file") if location else function.get("file") if function else None,
                        "line": location.get("line") if location else None, "column": location.get("column") if location else None})
    warnings.extend(getattr(symbol_reader, "warnings", []))
    return {"member": member, "symbol_path": symbol_path, "symbol_format": debug_meta["format"],
            "uuid": binary_meta.get("uuid"), "build_id": binary_meta.get("build_id"),
            "architecture": binary_meta.get("architecture"), "slice_offset": binary_meta.get("slice_offset"),
            "image_base": image_base, "identity_status": identity_status,
            "identity_match_method": ("gnu_build_id" if binary_meta.get("build_id") and binary_meta["build_id"] == debug_meta.get("build_id")
                                      else "gnu_debuglink_crc32" if identity_status == "build_id_or_debuglink_matched" else identity_status)
                                     if identity_status != "embedded" else "embedded_image",
            "results": results, "resolved_count": sum(row["status"] != "unresolved" for row in results),
            "warnings": warnings}
