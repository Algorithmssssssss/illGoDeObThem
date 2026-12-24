"""Read AAB protobuf XML and resource entries using AAPT's wire field numbers."""

import re
import struct
from collections import defaultdict

from lxml import etree

# https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/tools/aapt2/Resources.proto


def _varint(data, position):
    value = 0
    for shift in range(0, 70, 7):
        if position >= len(data):
            raise ValueError("Truncated resource protobuf")
        byte = data[position]
        position += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, position
    raise ValueError("Invalid resource protobuf integer")


def _fields(data):
    fields = defaultdict(list)
    pos = 0
    count = 0
    while pos < len(data):
        count += 1
        if count > 1_000_000:
            raise ValueError("Too many resource protobuf fields")
        tag, pos = _varint(data, pos)
        number, wire = tag >> 3, tag & 7
        if not number:
            raise ValueError("Invalid resource protobuf field")
        if wire == 0:
            value, pos = _varint(data, pos)
        elif wire in (1, 2, 5):
            size = 8 if wire == 1 else 4 if wire == 5 else None
            if size is None:
                size, pos = _varint(data, pos)
            if pos + size > len(data):
                raise ValueError("Truncated resource protobuf field")
            value = data[pos:pos + size]
            pos += size
        else:
            raise ValueError("Unsupported resource protobuf wire type")
        fields[number].append(value)
    return fields


def _first(fields, number, default=b""):
    return fields.get(number, [default])[0]


def _text(fields, number):
    return _first(fields, number).decode("utf-8", "replace")


def _item(data):
    fields = _fields(data)
    if 1 in fields:
        ref = _fields(_first(fields, 1))
        prefix = "?" if _first(ref, 1, 0) == 1 else "@"
        name = _text(ref, 3)
        return prefix + (name or f"0x{_first(ref, 2, 0):08x}")
    for number in (2, 3, 4, 5):
        if number in fields:
            return _text(_fields(_first(fields, number)), 1)
    if 7 in fields:
        primitive = _fields(_first(fields, 7))
        if 8 in primitive:
            return "true" if _first(primitive, 8, 0) else "false"
        if 6 in primitive:
            value = _first(primitive, 6, 0) & 0xffffffff
            return str(value - 0x100000000 if value >= 0x80000000 else value)
        if 7 in primitive:
            return hex(_first(primitive, 7, 0))
        if 3 in primitive:
            return str(struct.unpack("<f", _first(primitive, 3))[0])
        for number in (9, 10, 11, 12):
            if number in primitive:
                return f"#{_first(primitive, number, 0):x}"
        if 1 in primitive:
            return "@null"
        if 2 in primitive:
            return "@empty"
    return None


def _qname(uri, name):
    return f"{{{uri}}}{name}" if uri else name


def _element(node, depth=0):
    if depth > 128:
        raise ValueError("Resource XML nesting exceeds the inspection limit")
    element = _fields(_first(_fields(node), 1))
    name = _text(element, 3)
    if not name:
        raise ValueError("Invalid bundle protobuf XML element")
    nsmap = {}
    for encoded in element.get(1, []):
        namespace = _fields(encoded)
        uri = _text(namespace, 2)
        if uri:
            nsmap[_text(namespace, 1) or None] = uri
    root = etree.Element(_qname(_text(element, 2), name), nsmap=nsmap or None)
    for encoded in element.get(4, []):
        attr = _fields(encoded)
        value = _text(attr, 3)
        if not value and 6 in attr:
            value = _item(_first(attr, 6))
            if value is None:
                value = "[unsupported compiled value]"
        root.set(_qname(_text(attr, 1), _text(attr, 2)), value)
    for encoded in element.get(5, []):
        child = _fields(encoded)
        if 1 in child:
            root.append(_element(encoded, depth + 1))
        elif 2 in child:
            text = _text(child, 2)
            if len(root):
                root[-1].tail = (root[-1].tail or "") + text
            else:
                root.text = (root.text or "") + text
    return root


def decode_proto_xml(data):
    return _element(data)


def bundle_resource_catalog(archive):
    from .package_security import MAX_TABLE, MAX_RESOURCES, _read

    names = set(archive.namelist())
    rows = []
    count = 0
    for member in sorted(name for name in names if re.fullmatch(r"[^/]+/resources\.pb", name)):
        module = member.split("/", 1)[0]
        for raw_package in _fields(_read(archive, member, MAX_TABLE)).get(2, []):
            package = _fields(raw_package)
            pid = _first(_fields(_first(package, 1)), 1, 0)
            for raw_type in package.get(3, []):
                resource_type = _fields(raw_type)
                tid = _first(_fields(_first(resource_type, 1)), 1, 0)
                for raw_entry in resource_type.get(3, []):
                    entry = _fields(raw_entry)
                    eid = _first(_fields(_first(entry, 1)), 1, 0)
                    count += 1
                    if len(rows) >= MAX_RESOURCES:
                        continue
                    values = []
                    configs = entry.get(6, [])
                    for index, raw_config in enumerate(configs[:32]):
                        config = _fields(raw_config)
                        value = _fields(_first(config, 2))
                        literal = _item(_first(value, 4)) if 4 in value else None
                        row = {"configuration_index": index, "value": literal}
                        if literal is None:
                            row["value_kind"] = "compound_or_unsupported"
                        if isinstance(literal, str) and module + "/" + literal in names:
                            row["path"] = module + "/" + literal
                        values.append(row)
                    rows.append({"module": module, "package": _text(package, 2), "type": _text(resource_type, 2),
                                 "name": _text(entry, 2), "resource_id": f"0x{(pid << 24) | (tid << 16) | eid:08x}",
                                 "resource_name": f"@{_text(package, 2)}:{_text(resource_type, 2)}/{_text(entry, 2)}",
                                 "values": values, "values_truncated": len(configs) > len(values)})
    return {"resources": rows, "total_resources": count, "index_truncated": count > len(rows),
            "source": "resources.pb"}
