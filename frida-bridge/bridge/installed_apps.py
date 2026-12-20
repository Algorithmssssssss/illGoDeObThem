"""Inspect an installed app package through USB installation proxy and read-only AFC2."""

import base64
import hashlib
import plistlib
import re
import subprocess
import sys
from pathlib import Path

from .afc_read import AFCError, AFCUnavailable, open_afc2
from .iphone_logs import devices, validate_device

MAX_SLICE_BYTES = 64 * 1024
MAX_HASH_BYTES = 2 * 1024 * 1024 * 1024


def _device(body):
    available = devices()
    if body.get("device_id"):
        udid = validate_device(body)
        if not any(item["id"] == udid for item in available):
            raise ValueError("Selected USB iPhone is not connected")
        return udid
    if len(available) != 1:
        raise ValueError("Connect one USB iPhone or specify its device_id from list_iphone_log_devices")
    return available[0]["id"]


def installation_info(udid, bundle_id):
    if not isinstance(bundle_id, str) or len(bundle_id) > 255 or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+", bundle_id):
        raise ValueError("Specify an exact installed bundle ID")
    attributes = ("CFBundleIdentifier", "CFBundleExecutable", "CFBundleDisplayName", "CFBundleVersion", "CFBundleShortVersionString", "Path", "ApplicationType")
    args = ["ideviceinstaller", "-u", udid, "list", "--all", "--xml", "-b", bundle_id]
    for key in attributes:
        args.extend(["-a", key])
    try:
        result = subprocess.run(args, capture_output=True, timeout=25)
    except FileNotFoundError as exc:
        raise RuntimeError("Install ideviceinstaller on the USB host") from exc
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace").strip() or "Installed-app lookup failed")
    output = result.stdout
    start, end = output.find(b"<?xml"), output.rfind(b"</plist>")
    if start >= 0 and end >= start:
        output = output[start:end + len(b"</plist>")]
    data = plistlib.loads(output)
    if isinstance(data, dict):
        entries = data.get("CurrentList") or list(data.values())
    else:
        entries = data
    app = next((entry for entry in entries if isinstance(entry, dict) and entry.get("CFBundleIdentifier") == bundle_id), None)
    if not app:
        raise ValueError("Bundle ID was not found on this iPhone")
    return {"bundle_id": bundle_id, "device_id": udid, "name": app.get("CFBundleDisplayName"),
            "version": app.get("CFBundleShortVersionString"), "build": app.get("CFBundleVersion"),
            "application_type": app.get("ApplicationType"), "bundle_path": app.get("Path"),
            "executable": app.get("CFBundleExecutable"), "metadata_source": "installation_proxy"}


def _package_path(app, member=None):
    root = app.get("bundle_path")
    if not isinstance(root, str) or not root.startswith("/") or not root.endswith(".app") or ".." in root.split("/"):
        raise AFCUnavailable("Installation proxy did not provide an installed app bundle path")
    name = member if member is not None else app.get("executable")
    if not isinstance(name, str) or not name or "\x00" in name or "\\" in name:
        raise ValueError("Specify a file path relative to the installed app bundle")
    if name.startswith(root + "/"):
        name = name[len(root) + 1:]
    if name.startswith("/") or any(part in ("", ".", "..") for part in name.split("/")):
        raise ValueError("File path must stay inside the installed app bundle")
    return root, name, root + "/" + name


def _check_path(connection, root, name):
    # Reject symlinks within the package so a requested member cannot escape it.
    current = root
    parts = name.split("/")
    for index, component in enumerate(parts):
        current += "/" + component
        expected = "S_IFREG" if index == len(parts) - 1 else "S_IFDIR"
        if connection.stat(current).get("st_ifmt") != expected:
            raise AFCError("Installed member is not a regular package file or crosses a symbolic link")


def _inspect_binary(source, include_hashes):
    # Reuse the exact Phase 1 parser from the same checkout on the USB host.
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    from api.app.macho import read_macho, hash_macho
    from api.app.code_signature import inspect_slice_signature

    images = read_macho(source, source.size)
    digest = None
    if include_hashes:
        if source.size > MAX_HASH_BYTES:
            raise AFCError("Installed executable exceeds the hash size limit")
        digest = hash_macho(source, images)
        if source.position != source.size:
            raise AFCError("Installed executable ended before its reported size")
    signatures = [{**image, **inspect_slice_signature(source, image, 0, 0, False)} for image in images]
    return {"size_bytes": source.size, "sha256": digest, "architectures": signatures}


def get_installed_app_info(body):
    udid = _device(body)
    app = installation_info(udid, body.get("bundle_id"))
    try:
        root, name, path = _package_path(app, body.get("member"))
        app.update(member=name, executable_path=f"{root}/{app['executable']}" if app.get("executable") else None, member_path=path)
        with open_afc2(udid) as connection:
            _check_path(connection, root, name)
            with connection.open(path) as source:
                binary = _inspect_binary(source, body.get("include_hashes", True))
        return {**app, "access_status": "available", "filesystem_service": "com.apple.afc2", "binary": binary}
    except (AFCError, ValueError, KeyError) as exc:
        return {**app, "access_status": "unavailable" if isinstance(exc, AFCUnavailable) else "inspection_failed", "access_error": str(exc), "binary": None}


def get_device_file_slice(body):
    udid = _device(body)
    app = installation_info(udid, body.get("bundle_id"))
    offset = body.get("offset", 0)
    length = body.get("length", 4096)
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0 or not isinstance(length, int) or isinstance(length, bool) or not 1 <= length <= MAX_SLICE_BYTES:
        raise ValueError(f"offset must be nonnegative and length must be 1–{MAX_SLICE_BYTES} bytes")
    try:
        root, name, path = _package_path(app, body.get("path"))
        with open_afc2(udid) as connection:
            _check_path(connection, root, name)
            with connection.open(path) as source:
                if offset > source.size:
                    raise ValueError("Offset exceeds installed file size")
                source.seek(offset)
                data = source.read(length)
                if len(data) != min(length, source.size - offset):
                    raise AFCError("Installed file changed or ended before the requested range")
                size = source.size
        return {"bundle_id": app["bundle_id"], "device_id": udid, "member": name, "path": path,
                "size_bytes": size, "offset": offset, "returned_bytes": len(data), "eof": offset + len(data) == size,
                "next_offset": offset + len(data) if offset + len(data) < size else None,
                "sha256": hashlib.sha256(data).hexdigest(), "base64": base64.b64encode(data).decode(), "hex_preview": data[:128].hex()}
    except AFCError as exc:
        return {"bundle_id": app["bundle_id"], "device_id": udid, "error": str(exc), "access_status": "unavailable" if isinstance(exc, AFCUnavailable) else "read_failed"}


def handle(action, body):
    if not isinstance(body, dict):
        raise ValueError("Expected a JSON object")
    if action == "info":
        return get_installed_app_info(body)
    if action == "slice":
        return get_device_file_slice(body)
    raise ValueError("Unknown installed-app operation")
