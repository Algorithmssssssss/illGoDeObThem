"""Mask recognized credentials in structured package metadata."""

import re
import xml.etree.ElementTree as ET

from .artifact_search import SECRET_PATTERNS

ANDROID = "{http://schemas.android.com/apk/res/android}"
ET.register_namespace("android", ANDROID[1:-1])
ET.register_namespace("dist", "http://schemas.android.com/apk/distribution")


def sensitive_key(key):
    normalized = re.sub(r"[^a-z0-9]", "", str(key).casefold())
    return any(token in normalized for token in (
        "apikey", "clientsecret", "secretkey", "privatekey", "accesstoken",
        "refreshtoken", "password", "awssecretaccesskey", "authorization",
    ))


def mask_text(value, key=""):
    if not isinstance(value, str):
        return value
    if sensitive_key(key) and value and not value.startswith(("@", "?")):
        return "[redacted]"
    try:
        raw = value.encode("utf-8")
        for pattern in SECRET_PATTERNS:
            raw = pattern.sub(b"[redacted]", raw, timeout=0.2)
        return raw.decode("utf-8", "replace")
    except TimeoutError:
        return "[redacted]"


def sanitize(value, key=""):
    if isinstance(value, dict):
        named_key = value.get("name") or value.get(ANDROID + "name") or ""
        attributes = value.get("attributes")
        if isinstance(attributes, dict):
            named_key = named_key or attributes.get("name") or attributes.get(ANDROID + "name") or ""
        return {name: sanitize(item, named_key if name in ("value", ANDROID + "value", "text") and named_key else name)
                for name, item in value.items()}
    if isinstance(value, list):
        return [sanitize(item, key) for item in value]
    return mask_text(value, key)


def sanitize_xml(xml):
    root = ET.fromstring(xml)
    for element in root.iter():
        name = element.get(ANDROID + "name") or element.get("name") or ""
        for key, value in list(element.attrib.items()):
            if key in ("value", ANDROID + "value") and name:
                element.set(key, mask_text(value, name))
            elif key not in ("name", ANDROID + "name"):
                element.set(key, mask_text(value, key.rsplit("}", 1)[-1]))
        if element.text:
            element.text = mask_text(element.text, name)
        if element.tail:
            element.tail = mask_text(element.tail)
    return ET.tostring(root, encoding="unicode")
