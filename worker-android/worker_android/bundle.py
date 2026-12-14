"""Android App Bundle support for static analysis."""

import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
import zipfile

BUNDLETOOL_JAR = os.environ.get("BUNDLETOOL_JAR", "/opt/bundletool.jar")
ANDROID = "{http://schemas.android.com/apk/res/android}"


def dex_members(bundle: zipfile.ZipFile) -> list[str]:
    return sorted(
        name for name in bundle.namelist()
        if re.fullmatch(r"[^/]+/dex/classes[0-9]*\.dex", name)
    )


def write_dex_archive(path: str, destination: str) -> None:
    # Both decompilers expect multidex entries at the archive root.
    with zipfile.ZipFile(path) as bundle, zipfile.ZipFile(destination, "w") as output:
        for number, name in enumerate(dex_members(bundle), start=1):
            target = "classes.dex" if number == 1 else f"classes{number}.dex"
            with bundle.open(name) as source, output.open(target, "w") as dest:
                shutil.copyfileobj(source, dest)


def parse_bundle_manifest(path: str, dex_count: int) -> dict:
    result = subprocess.run(
        ["java", "-jar", BUNDLETOOL_JAR, "dump", "manifest", f"--bundle={path}", "--module=base"],
        capture_output=True, timeout=120, check=True,
    )
    root = ET.fromstring(result.stdout)
    package = root.get("package", "")
    sdk = root.find("uses-sdk")
    app = root.find("application")
    label = app.get(ANDROID + "label", "") if app is not None else ""

    def names(query: str) -> list[str]:
        return [name for node in root.findall(query) if (name := node.get(ANDROID + "name"))]

    def qualified(name: str) -> str:
        if name.startswith("."):
            return package + name
        return name if "." in name else f"{package}.{name}"

    main_activity = None
    for activity in root.findall("application/activity") + root.findall("application/activity-alias"):
        for intent in activity.findall("intent-filter"):
            if (intent.find(f"action[@{ANDROID}name='android.intent.action.MAIN']") is not None
                    and intent.find(f"category[@{ANDROID}name='android.intent.category.LAUNCHER']") is not None):
                main_activity = qualified(activity.attrib[ANDROID + "name"])
                break
        if main_activity:
            break

    manifest = {
        "package": package,
        "app_name": None if label.startswith("@") else label,
        "version_name": root.get(ANDROID + "versionName"),
        "version_code": root.get(ANDROID + "versionCode"),
        "min_sdk_version": sdk.get(ANDROID + "minSdkVersion") if sdk is not None else None,
        "target_sdk_version": sdk.get(ANDROID + "targetSdkVersion") if sdk is not None else None,
        "is_multidex": dex_count > 1,
        "main_activity": main_activity,
        "permissions": names("uses-permission") + names("uses-permission-sdk-23"),
        "features": names("uses-feature"),
        "libraries": names("application/uses-library"),
    }
    for key, tag in (("activities", "activity"), ("services", "service"),
                     ("receivers", "receiver"), ("providers", "provider")):
        manifest[key] = [qualified(name) for name in names(f"application/{tag}")]
    return manifest
