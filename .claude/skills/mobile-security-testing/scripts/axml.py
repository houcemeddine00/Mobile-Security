"""Minimal decoder for Android binary XML (AXML).

Lets the skill read AndroidManifest.xml without the Android SDK. Resource references are
returned as '@0x7f...' because resources.arsc is not resolved here.
"""
from __future__ import annotations

import struct
from xml.etree import ElementTree as ET

ANDROID_NS = "http://schemas.android.com/apk/res/android"
_STRING_POOL, _RESOURCE_MAP, _START_ELEMENT, _END_ELEMENT = 0x0001, 0x0180, 0x0102, 0x0103
_NO_ENTRY = 0xFFFFFFFF

# Obfuscators may blank attribute names; the framework only trusts these resource ids.
_ATTR_IDS = {
    0x01010001: "label", 0x01010003: "name", 0x01010006: "permission", 0x01010009: "protectionLevel",
    0x0101000F: "debuggable", 0x01010010: "exported", 0x0101000E: "enabled", 0x01010018: "authorities",
    0x01010007: "readPermission", 0x01010008: "writePermission", 0x0101001B: "grantUriPermissions",
    0x01010027: "scheme", 0x01010028: "host", 0x01010202: "targetActivity", 0x0101020C: "minSdkVersion",
    0x01010270: "targetSdkVersion", 0x0101021B: "versionCode", 0x0101021C: "versionName",
    0x01010280: "allowBackup", 0x010104EC: "usesCleartextTraffic", 0x01010527: "networkSecurityConfig",
}


class AxmlError(ValueError):
    pass


def _strings(data: bytes, offset: int) -> list[str]:
    count, _styles, flags, start, _ = struct.unpack_from("<5I", data, offset + 8)
    header_size = struct.unpack_from("<H", data, offset + 2)[0]
    utf8 = bool(flags & 0x100)
    result: list[str] = []
    for index in range(count):
        pos = offset + start + struct.unpack_from("<I", data, offset + header_size + 4 * index)[0]
        if utf8:
            pos += 2 if data[pos] & 0x80 else 1  # length in characters, unused
            length = data[pos]
            pos += 1
            if length & 0x80:
                length = ((length & 0x7F) << 8) | data[pos]
                pos += 1
            result.append(data[pos:pos + length].decode("utf-8", "replace"))
        else:
            length = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            if length & 0x8000:
                length = ((length & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
                pos += 2
            result.append(data[pos:pos + 2 * length].decode("utf-16-le", "replace"))
    return result


def _value(kind: int, value: int, raw: int, strings: list[str]) -> str:
    if raw != _NO_ENTRY:
        return strings[raw]
    if kind == 0x03:
        return strings[value]
    if kind == 0x12:
        return "true" if value else "false"
    if kind in (0x01, 0x02):
        return f"@0x{value:08x}"
    if kind == 0x04:
        return str(struct.unpack("<f", struct.pack("<I", value))[0])
    if kind == 0x11:
        return f"0x{value:x}"
    return str(value - (1 << 32) if value & 0x80000000 else value)


def parse_axml(data: bytes) -> ET.Element:
    """Decode a binary XML document into an ElementTree element."""
    try:
        return _parse(data)
    except (struct.error, IndexError) as exc:
        raise AxmlError(f"Malformed binary XML: {exc}") from exc


def _parse(data: bytes) -> ET.Element:
    if struct.unpack_from("<H", data, 0)[0] != 0x0003:
        raise AxmlError("Not an Android binary XML document")
    strings: list[str] = []
    resource_ids: list[int] = []
    stack: list[ET.Element] = []
    root: ET.Element | None = None
    offset = struct.unpack_from("<H", data, 2)[0]
    while offset + 8 <= len(data):
        chunk, _header, size = struct.unpack_from("<HHI", data, offset)
        if size < 8:
            raise AxmlError("Invalid chunk size")
        if chunk == _STRING_POOL:
            strings = _strings(data, offset)
        elif chunk == _RESOURCE_MAP:
            resource_ids = list(struct.unpack_from(f"<{(size - 8) // 4}I", data, offset + 8))
        elif chunk == _START_ELEMENT:
            body = offset + 16
            _ns, name, attr_start, attr_size, attr_count = struct.unpack_from("<IIHHH", data, body)
            element = ET.Element(strings[name])
            for index in range(attr_count):
                at = body + attr_start + index * attr_size
                ns, attr, raw, _sz, _res, kind, value = struct.unpack_from("<IIIHBBI", data, at)
                resource = resource_ids[attr] if attr < len(resource_ids) else 0
                attr_name = _ATTR_IDS.get(resource) or strings[attr]
                qualified = ns != _NO_ENTRY or resource in _ATTR_IDS
                key = f"{{{ANDROID_NS}}}{attr_name}" if qualified else attr_name
                element.set(key, _value(kind, value, raw, strings))
            if stack:
                stack[-1].append(element)
            elif root is None:
                root = element
            stack.append(element)
        elif chunk == _END_ELEMENT and stack:
            stack.pop()
        offset += size
    if root is None:
        raise AxmlError("No root element found")
    return root
