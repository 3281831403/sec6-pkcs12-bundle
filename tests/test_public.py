"""Public contract tests for PFX bundle import."""

from __future__ import annotations

import pytest

from p12bundle import parse_pfx

DATA = "1.2.840.113549.1.7.1"
KEYBAG = "1.2.840.113549.1.12.10.1.1"
FRIENDLY = "1.2.840.113549.1.9.20"

PFX3 = bytes.fromhex(
    "3081c0020103307906092a864886f70d010701a06c046a3068306606092a864886f70d010701a059045730553053060b"
    "2a864886f70d010c0a0101a0273025020100042000000000000000000000000000000000000000000000000000000000"
    "00000000311b301906092a864886f70d010914310c1e0a0041006c00690063006530403031300d060960864801650304"
    "020105000420573fed969d750fe2fc6243bdf6c6a7537acf648a481d240082420fb8f874203804083132333435363738"
    "020103"
)


def _length(n):
    if n < 0x80:
        return bytes([n])
    return b"\x81" + bytes([n])


def _tlv(tag, body):
    return bytes([tag]) + _length(len(body)) + body


def _int(value):
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    return _tlv(0x02, body)


def _seq(*parts):
    return _tlv(0x30, b"".join(parts))


def _set(*parts):
    return _tlv(0x31, b"".join(parts))


def _oid(text):
    arcs = [int(part) for part in text.split(".")]
    body = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, body)


def _content_info(oid, inner):
    return _seq(_oid(oid), _tlv(0xA0, _tlv(0x04, inner)))


def _attribute(oid, value_tag, value):
    return _seq(_oid(oid), _set(_tlv(value_tag, value)))


def _key_bag(attributes=None):
    value = _seq(_int(0), _tlv(0x04, b"\x00" * 32))
    parts = [_oid(KEYBAG), _tlv(0xA0, value)]
    if attributes is not None:
        parts.append(attributes)
    return _seq(*parts)


def _pfx(*bags, version=3, oid=DATA):
    authenticated = _seq(_content_info(DATA, _seq(*bags)))
    return _seq(_int(version), _content_info(oid, authenticated))


def test_valid_bundle_reports_verified_mac() -> None:
    parsed = parse_pfx(PFX3, "alice")
    assert parsed["mac"]["verified"] is True
    assert parsed["mac"]["iterations"] == 3
    assert parsed["bags"][0]["friendly_name"] == "Alice"


def test_unsupported_pfx_version_is_rejected() -> None:
    with pytest.raises(ValueError):
        parse_pfx(_pfx(_key_bag(), version=2))


def test_non_data_auth_safe_content_type_is_rejected() -> None:
    broken = _pfx(_key_bag(), oid="1.2.840.113549.1.7.6")
    with pytest.raises(ValueError):
        parse_pfx(broken)


def test_unknown_bag_type_is_rejected() -> None:
    odd = _seq(_oid("1.2.3.4"), _tlv(0xA0, _seq(_int(0))))
    with pytest.raises(ValueError):
        parse_pfx(_pfx(odd))


def test_duplicate_friendly_name_attribute_is_rejected() -> None:
    attributes = _set(
        _attribute(FRIENDLY, 0x1E, "Alice".encode("utf-16-be")),
        _attribute(FRIENDLY, 0x1E, "Bob".encode("utf-16-be")),
    )
    with pytest.raises(ValueError):
        parse_pfx(_pfx(_key_bag(attributes)))