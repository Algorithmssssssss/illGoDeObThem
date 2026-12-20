import mimetypes
import plistlib
import zipfile
from typing import Callable

from .binarycache import cache_path, mapped_binary
from .codesize import measure_code
from .flutter_names import recover_names
from .flutter import flutter_functions, text_range
from .machoinfo import extract_entitlements
from .objc_metadata import extract_objc_classes
from .symtab import extract_code_symbols

ProgressFn = Callable[[int, str | None, str | None], None]


def _index_archive(archive: zipfile.ZipFile) -> tuple[list[dict], dict[str, zipfile.ZipInfo]]:
    # ZIP directories can be implicit. Index each parent once without inflating assets.
    nodes = {}
    members = {}
    for member in archive.infolist():
        path = member.filename.rstrip("/")
        if member.filename.startswith("/") or ".." in path.split("/"):
            raise ValueError(f"Unsafe IPA entry path: {member.filename!r}")
        parent = None
        parts = [part for part in path.split("/") if part not in ("", ".")]
        for index, name in enumerate(parts):
            current = f"{parent}/{name}" if parent else name
            is_dir = index < len(parts) - 1 or member.is_dir()
            kind = "dir" if is_dir else "file"
            if current in nodes and nodes[current]["kind"] != kind:
                raise ValueError(f"Conflicting IPA entry: {current!r}")
            if not is_dir or current not in nodes:
                nodes[current] = {
                    "parent_path": parent,
                    "path": current,
                    "name": name,
                    "kind": kind,
                    "size_bytes": None if is_dir else member.file_size,
                    "mime_guess": None if is_dir else mimetypes.guess_type(name)[0],
                    "is_main_binary": False,
                }
            parent = current
        if parent and not member.is_dir():
            members[parent] = member
    return list(nodes.values()), members


def analyze(ipa_id: str, storage_path: str, progress: ProgressFn) -> dict:
    progress(5, "Reading IPA archive", "extract")
    with zipfile.ZipFile(storage_path) as archive:
        progress(30, "Building file tree", "extract")
        nodes, members = _index_archive(archive)
        app_dir = next((
            node["path"] for node in nodes
            if node["kind"] == "dir" and node["parent_path"] == "Payload"
            and node["name"].endswith(".app")
        ), None)
        plists_out: list[dict] = []
        objc_classes: list[dict] = []
        objc_warnings: list[str] = []
        symbols: list[dict] = []
        binary_stats: dict | None = None
        main_binary_rel = None
        native_range = None
        framework = f"{app_dir}/Frameworks/App.framework/App"
        engine = f"{app_dir}/Frameworks/Flutter.framework/Flutter"
        has_flutter = framework in members and engine in members

        info_path = f"{app_dir}/Info.plist"
        if app_dir and info_path in members:
            info = plistlib.loads(archive.read(members[info_path]))
            plists_out.append({"node_path": info_path, "kind": "info", "parsed": info})
            executable = info.get("CFBundleExecutable")
            if executable and f"{app_dir}/{executable}" in members:
                main_binary_rel = f"{app_dir}/{executable}"

        if main_binary_rel:
            progress(45, "Reading main executable", "extract")
            with (
                archive.open(members[main_binary_rel]) as source,
                mapped_binary(ipa_id, source) as binary,
            ):
                binary_data, slice_offset, slice_size = binary
                if has_flutter:
                    try:
                        native_range = text_range(binary_data, slice_offset)
                    except ValueError:
                        has_flutter = False
                        objc_warnings.append("Cannot determine the native address range for Flutter analysis.")
                progress(55, "Parsing entitlements", "extract")
                try:
                    entitlements = extract_entitlements(binary_data, slice_offset)
                except Exception:
                    entitlements = None
                if entitlements is not None:
                    plists_out.append(
                        {"node_path": main_binary_rel, "kind": "entitlements", "parsed": entitlements}
                    )

                progress(65, "Parsing Objective-C class metadata", "extract")
                try:
                    objc_result = extract_objc_classes(binary_data, slice_offset, slice_size=slice_size)
                    objc_classes = objc_result["classes"]
                    objc_warnings = objc_result["warnings"]
                except Exception as exc:
                    objc_warnings = [f"Objective-C metadata extraction failed: {exc}"]

                progress(75, "Parsing symbol table", "extract")
                try:
                    symbols = extract_code_symbols(binary_data, slice_offset)
                except Exception:
                    symbols = []

                progress(82, "Measuring function sizes", "extract")
                try:
                    binary_stats = measure_code(binary_data, slice_offset, slice_size, objc_classes, symbols)
                    binary_stats["path"] = main_binary_rel
                except Exception:
                    binary_stats = None

        if main_binary_rel:
            for n in nodes:
                if n["path"] == main_binary_rel:
                    n["is_main_binary"] = True

        if has_flutter:
            progress(86, "Indexing Flutter AOT functions", "extract")
            try:
                with (
                    archive.open(members[framework]) as source,
                    mapped_binary(f"{ipa_id}.flutter", source) as binary,
                ):
                    data, offset, _ = binary
                    flutter = flutter_functions(data, offset, native_range)
                progress(88, "Recovering Dart function names", "extract")
                recover_names(cache_path(f"{ipa_id}.flutter"), flutter)
                symbols.extend(flutter)
            except Exception as exc:
                objc_warnings.append(f"Flutter function analysis unavailable: {exc}")

        progress(90, "Finalizing", "extract")
        return {
            "file_tree": nodes,
            "plists": plists_out,
            "objc_classes": objc_classes,
            "objc_warnings": objc_warnings,
            "symbols": symbols,
            "binary_stats": binary_stats,
        }
