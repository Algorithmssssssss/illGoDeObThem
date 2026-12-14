import gc
import logging
import mimetypes
import os
import shutil
import tempfile
import zipfile
from typing import Callable

from .bundle import dex_members, parse_bundle_manifest

EXTRACT_ROOT = os.environ.get("EXTRACT_DIR", "/work")

ProgressFn = Callable[[int, str | None, str | None], None]

# androguard logs verbosely at DEBUG/INFO via both stdlib logging and loguru;
# neither is useful in a Celery worker's output.
logging.getLogger("androguard").setLevel(logging.ERROR)
try:
    from loguru import logger as _loguru_logger

    _loguru_logger.remove()
except Exception:
    pass


def _safe_extract(zf: zipfile.ZipFile, dest: str) -> None:
    dest_abs = os.path.abspath(dest)
    for member in zf.infolist():
        member_path = os.path.abspath(os.path.join(dest, member.filename))
        if member_path != dest_abs and not member_path.startswith(dest_abs + os.sep):
            raise ValueError(f"Refusing to extract unsafe zip entry path: {member.filename!r}")
    zf.extractall(dest)


def _guess_mime(name: str) -> str | None:
    mime, _ = mimetypes.guess_type(name)
    return mime


def _is_dex_file(name: str) -> bool:
    return name == "classes.dex" or (name.startswith("classes") and name.endswith(".dex"))


def _build_file_tree(root_dir: str) -> list[dict]:
    nodes: list[dict] = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        rel_dir = os.path.relpath(dirpath, root_dir)
        rel_dir = "" if rel_dir == "." else rel_dir

        for d in dirnames:
            rel_path = f"{rel_dir}/{d}" if rel_dir else d
            nodes.append(
                {
                    "parent_path": rel_dir or None,
                    "path": rel_path,
                    "name": d,
                    "kind": "dir",
                    "size_bytes": None,
                    "mime_guess": None,
                    "is_main_binary": False,
                }
            )

        for fname in filenames:
            rel_path = f"{rel_dir}/{fname}" if rel_dir else fname
            full_path = os.path.join(dirpath, fname)
            try:
                size = os.path.getsize(full_path)
            except OSError:
                size = None
            nodes.append(
                {
                    "parent_path": rel_dir or None,
                    "path": rel_path,
                    "name": fname,
                    "kind": "file",
                    "size_bytes": size,
                    "mime_guess": _guess_mime(fname),
                    "is_main_binary": _is_dex_file(fname),
                }
            )
    return nodes


def _dotted_class_name(raw: str) -> str:
    """'Lcom/foo/Bar$Inner;' -> 'com.foo.Bar$Inner'"""
    name = raw
    if name.startswith("L") and name.endswith(";"):
        name = name[1:-1]
    return name.replace("/", ".")


def _parse_manifest(apk) -> dict:
    return {
        "package": apk.get_package(),
        "app_name": apk.get_app_name(),
        "version_name": apk.get_androidversion_name(),
        "version_code": apk.get_androidversion_code(),
        "min_sdk_version": apk.get_min_sdk_version(),
        "target_sdk_version": apk.get_target_sdk_version(),
        "is_multidex": apk.is_multidex(),
        "is_signed": apk.is_signed(),
        "main_activity": apk.get_main_activity(),
        "permissions": apk.get_permissions(),
        "activities": apk.get_activities(),
        "services": apk.get_services(),
        "receivers": apk.get_receivers(),
        "providers": apk.get_providers(),
        "features": apk.get_features(),
        "libraries": apk.get_libraries(),
    }


def _parse_dex_classes(dex) -> tuple[list[dict], int]:
    """Read class/method/field metadata straight from a DEX.

    Deliberately avoids androguard's ``Analysis`` layer: that eagerly builds a
    ``MethodAnalysis`` (decoded instructions + basic blocks) for every method
    and cross-references them, which costs multiple GB on a large multidex APK.
    Everything the UI needs is already on the DEX class/field/method items.
    """
    classes: list[dict] = []
    unresolved = 0

    for class_def in dex.get_classes():
        try:
            interfaces = [_dotted_class_name(i) for i in (class_def.get_interfaces() or [])]
            methods = [
                {
                    "name": method.get_name(),
                    "descriptor": method.get_descriptor(),
                    "access_flags": method.get_access_flags_string(),
                }
                for method in class_def.get_methods()
            ]
            fields = [
                {
                    "name": field.get_name(),
                    "descriptor": field.get_descriptor(),
                    "access_flags": field.get_access_flags_string(),
                }
                for field in class_def.get_fields()
            ]
            classes.append(
                {
                    "name": _dotted_class_name(class_def.get_name()),
                    "superclass": (
                        _dotted_class_name(class_def.get_superclassname())
                        if class_def.get_superclassname()
                        else None
                    ),
                    "interfaces": interfaces,
                    "access_flags": class_def.get_access_flags_string(),
                    "methods": methods,
                    "fields": fields,
                }
            )
        except Exception:
            unresolved += 1

    return classes, unresolved


def analyze(apk_id: str, storage_path: str, progress: ProgressFn) -> dict:
    is_bundle = storage_path.lower().endswith(".aab")
    progress(5, "Extracting AAB" if is_bundle else "Extracting APK", "extract")
    os.makedirs(EXTRACT_ROOT, exist_ok=True)
    work_dir = tempfile.mkdtemp(prefix="apk_", dir=EXTRACT_ROOT)
    try:
        with zipfile.ZipFile(storage_path) as zf:
            _safe_extract(zf, work_dir)
            if is_bundle:
                members = dex_members(zf)
            else:
                members = sorted(name for name in os.listdir(work_dir) if _is_dex_file(name))

        progress(25, "Building file tree", "extract")
        nodes = _build_file_tree(work_dir)

        manifest_warnings: list[str] = []
        manifest: dict = {}
        classes: list[dict] = []

        progress(45, "Parsing AndroidManifest.xml", "extract")
        try:
            if is_bundle:
                manifest = parse_bundle_manifest(storage_path, len(members))
            else:
                # Avoid AnalyzeAPK's memory-intensive whole-program cross references.
                from androguard.core.apk import APK

                manifest = _parse_manifest(APK(storage_path))
        except Exception as exc:
            manifest_warnings.append(f"Manifest parsing failed: {exc}")

        progress(65, "Parsing DEX class list", "extract")
        resolved = 0
        unresolved = 0
        try:
            from androguard.core.dex import DEX

            for member in members:
                dex_path = os.path.join(work_dir, member)
                if not os.path.isfile(dex_path):
                    continue
                with open(dex_path, "rb") as dex_file:
                    dex = DEX(dex_file.read())
                try:
                    dex_classes, dex_unresolved = _parse_dex_classes(dex)
                finally:
                    # Drop each DEX before opening the next so peak memory stays
                    # at roughly one DEX plus the JSON-ready class list.
                    del dex
                resolved += len(dex_classes)
                unresolved += dex_unresolved
                classes.extend(dex_classes)
                gc.collect()
        except Exception as exc:
            manifest_warnings.append(f"DEX parsing failed: {exc}")

        if unresolved:
            manifest_warnings.append(
                f"{unresolved} of {resolved + unresolved} classes could not be fully parsed."
            )

        classes.sort(key=lambda c: c["name"].lower())

        progress(90, "Finalizing", "extract")
        return {
            "file_tree": nodes,
            "manifest": manifest,
            "classes": classes,
            "warnings": manifest_warnings,
        }
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
