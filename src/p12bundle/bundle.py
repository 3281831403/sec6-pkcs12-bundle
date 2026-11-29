"""PKCS#12 PFX bundle parsing with PKCS#12 MAC verification."""

from __future__ import annotations

import hashlib
import hmac

_DATA_OID = "1.2.840.113549.1.7.1"
_SHA256_OID = "2.16.840.1.101.3.4.2.1"
_FRIENDLY_NAME_OID = "1.2.840.113549.1.9.20"
_LOCAL_KEY_ID_OID = "1.2.840.113549.1.9.21"
_X509_CERT_OID = "1.2.840.113549.1.9.22.1"

_BAG_TYPES = {
    "1.2.840.113549.1.12.10.1.1": "keyBag",
    "1.2.840.113549.1.12.10.1.2": "pkcs8ShroudedKeyBag",
    "1.2.840.113549.1.12.10.1.3": "certBag",
    "1.2.840.113549.1.12.10.1.4": "crlBag",
    "1.2.840.113549.1.12.10.1.5": "secretBag",
    "1.2.840.113549.1.12.10.1.6": "safeContentsBag",
}

_MAX_NESTING_DEPTH = 4
_MAX_ITERATIONS = 100000


def _take(data, offset, count):
    end = offset + count
    if count < 0 or end > len(data):
        raise ValueError("truncated DER")
    return data[offset:end], end


def _head(data, offset):
    if offset >= len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:
        raise ValueError("unsupported tag form")
    if offset >= len(data):
        raise ValueError("truncated DER")
    first = data[offset]
    offset += 1
    if first < 0x80:
        size = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise ValueError("invalid DER length")
        raw, offset = _take(data, offset, count)
        if raw[0] == 0:
            raise ValueError("non-minimal DER length")
        size = int.from_bytes(raw, "big")
        if size < 0x80:
            raise ValueError("non-minimal DER length")
    body, offset = _take(data, offset, size)
    return tag, body, offset


def _only(data, tag):
    actual, body, end = _head(data, 0)
    if actual != tag:
        raise ValueError("unexpected tag")
    if end != len(data):
        raise ValueError("trailing DER")
    return body


def _items(data):
    result = []
    offset = 0
    while offset < len(data):
        tag, body, offset = _head(data, offset)
        result.append((tag, body))
    return result


def _int_body(body):
    if not body:
        raise ValueError("invalid INTEGER")
    if body[0] & 0x80:
        raise ValueError("negative INTEGER")
    if len(body) > 1 and body[0] == 0 and body[1] < 0x80:
        raise ValueError("non-minimal INTEGER")
    return int.from_bytes(body, "big")


def _oid_body(body):
    if not body:
        raise ValueError("invalid OID")
    subids = []
    value = 0
    open_arc = False
    for octet in body:
        if not open_arc:
            if octet == 0x80:
                raise ValueError("non-minimal OID arc")
            open_arc = True
        value = (value << 7) | (octet & 0x7F)
        if octet & 0x80:
            continue
        subids.append(value)
        value = 0
        open_arc = False
    if open_arc or not subids:
        raise ValueError("truncated OID")
    first = subids[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    arcs.extend(subids[1:])
    return ".".join(str(arc) for arc in arcs)


def _pkcs12_kdf(password, salt, iterations, key_length):
    """PKCS#12 Appendix B.2 key derivation with SHA-256."""
    block = 32
    diversifier = bytes([3]) * block
    salt_block = salt * ((block * ((len(salt) + block - 1) // block)) // len(salt))
    secret = password * (
        (block * ((len(password) + block - 1) // block)) // len(password)
    )
    buffer = bytearray(salt_block + secret)
    output = b""
    while len(output) < key_length:
        digest = hashlib.sha256(diversifier + bytes(buffer)).digest()
        for _ in range(iterations - 1):
            digest = hashlib.sha256(digest).digest()
        output += digest
        repeated = (digest * (block // len(digest) + 1))[:block]
        addend = int.from_bytes(repeated, "big")
        for start in range(0, len(buffer), block):
            chunk = int.from_bytes(buffer[start:start + block], "big")
            chunk = (chunk + addend + 1) % (1 << (8 * block))
            buffer[start:start + block] = chunk.to_bytes(block, "big")
    return output[:key_length]


def derive_mac_key(password, salt, iterations):
    """Derive the PKCS#12 MAC key for a password and salt."""
    if not isinstance(password, str):
        raise ValueError("invalid password")
    if not isinstance(salt, (bytes, bytearray)) or not salt:
        raise ValueError("invalid salt")
    if not isinstance(iterations, int) or isinstance(iterations, bool):
        raise ValueError("invalid iteration count")
    if iterations < 1 or iterations > _MAX_ITERATIONS:
        raise ValueError("invalid iteration count")
    encoded = password.encode("utf-16-be") + b"\x00\x00"
    return _pkcs12_kdf(encoded, bytes(salt), iterations, 32)


def _content_info(body, expected_oid):
    fields = _items(body)
    if len(fields) != 2:
        raise ValueError("invalid ContentInfo")
    if fields[0][0] != 0x06 or fields[1][0] != 0xA0:
        raise ValueError("invalid ContentInfo")
    if _oid_body(fields[0][1]) != expected_oid:
        raise ValueError("unexpected content type")
    tag, value, end = _head(fields[1][1], 0)
    if tag != 0x04:
        raise ValueError("invalid content")
    if end != len(fields[1][1]):
        raise ValueError("invalid content")
    if not value:
        raise ValueError("empty content")
    return value


def _attributes(body):
    attributes = {}
    for tag, value in _items(body):
        if tag != 0x30:
            raise ValueError("invalid attribute")
        fields = _items(value)
        if len(fields) != 2:
            raise ValueError("invalid attribute")
        if fields[0][0] != 0x06 or fields[1][0] != 0x31:
            raise ValueError("invalid attribute")
        oid = _oid_body(fields[0][1])
        if oid in attributes:
            raise ValueError("duplicate attribute")
        values = _items(fields[1][1])
        if len(values) != 1:
            raise ValueError("invalid attribute values")
        attributes[oid] = values[0]
    return attributes


def _cert_bag(value_body):
    fields = _items(value_body)
    if len(fields) != 2 or fields[0][0] != 0x06 or fields[1][0] != 0xA0:
        raise ValueError("invalid cert bag")
    if _oid_body(fields[0][1]) != _X509_CERT_OID:
        raise ValueError("unsupported cert type")
    tag, data, end = _head(fields[1][1], 0)
    if tag != 0x04 or end != len(fields[1][1]):
        raise ValueError("invalid cert value")
    return data


def _friendly_name(value_tag, value_body):
    if value_tag != 0x1E:
        raise ValueError("invalid friendly name")
    try:
        return value_body.decode("utf-16-be")
    except UnicodeDecodeError:
        raise ValueError("invalid friendly name") from None


def _safe_bag(data, depth):
    fields = _items(data)
    if len(fields) not in (2, 3):
        raise ValueError("invalid SafeBag")
    if fields[0][0] != 0x06 or fields[1][0] != 0xA0:
        raise ValueError("invalid SafeBag")
    oid = _oid_body(fields[0][1])
    kind = _BAG_TYPES.get(oid)
    if kind is None:
        raise ValueError("unsupported bag type")
    inner = fields[1][1]
    if not inner:
        raise ValueError("empty bag value")
    tag, body, end = _head(inner, 0)
    if end != len(inner):
        raise ValueError("invalid bag value")

    friendly = None
    local_key_id = None
    if len(fields) == 3:
        if fields[2][0] != 0x31:
            raise ValueError("invalid bag attributes")
        attributes = _attributes(fields[2][1])
        if _FRIENDLY_NAME_OID in attributes:
            friendly = _friendly_name(*attributes[_FRIENDLY_NAME_OID])
        if _LOCAL_KEY_ID_OID in attributes:
            value_tag, value_body = attributes[_LOCAL_KEY_ID_OID]
            if value_tag != 0x04:
                raise ValueError("invalid local key id")
            local_key_id = value_body

    result = {
        "type": kind,
        "oid": oid,
        "value": inner,
        "friendly_name": friendly,
        "local_key_id": local_key_id,
    }
    if kind == "keyBag":
        if tag != 0x30:
            raise ValueError("invalid key bag")
    elif kind == "certBag":
        if tag != 0x30:
            raise ValueError("invalid cert bag")
        result["certificate"] = _cert_bag(body)
    elif kind == "safeContentsBag":
        if tag != 0x30:
            raise ValueError("invalid safe contents bag")
        result["children"] = _safe_contents(inner, depth + 1)
    return result


def _safe_contents(data, depth):
    if depth > _MAX_NESTING_DEPTH:
        raise ValueError("safe contents nested too deeply")
    body = _only(data, 0x30)
    bags = []
    for tag, value in _items(body):
        if tag != 0x30:
            raise ValueError("invalid SafeContents")
        bags.append(_safe_bag(value, depth))
    return bags


def _mac_data(body, password, auth_safe):
    fields = _items(body)
    if len(fields) not in (2, 3):
        raise ValueError("invalid MacData")
    if fields[0][0] != 0x30:
        raise ValueError("invalid MacData")
    digest_info = _items(fields[0][1])
    if len(digest_info) != 2:
        raise ValueError("invalid MacData")
    if digest_info[0][0] != 0x30 or digest_info[1][0] != 0x04:
        raise ValueError("invalid MacData")
    algorithm = _items(digest_info[0][1])
    if not algorithm or len(algorithm) > 2 or algorithm[0][0] != 0x06:
        raise ValueError("invalid digest algorithm")
    if _oid_body(algorithm[0][1]) != _SHA256_OID:
        raise ValueError("unsupported digest algorithm")
    if len(algorithm) == 2 and (algorithm[1][0] != 0x05 or algorithm[1][1]):
        raise ValueError("invalid digest parameters")
    digest = digest_info[1][1]
    if len(digest) != 32:
        raise ValueError("invalid digest length")
    if fields[1][0] != 0x04 or not fields[1][1]:
        raise ValueError("invalid mac salt")
    salt = fields[1][1]
    iterations = 1
    if len(fields) == 3:
        if fields[2][0] != 0x02:
            raise ValueError("invalid iteration count")
        iterations = _int_body(fields[2][1])
    if iterations < 1 or iterations > _MAX_ITERATIONS:
        raise ValueError("invalid iteration count")
    expected = hmac.new(
        derive_mac_key(password, salt, iterations),
        auth_safe,
        hashlib.sha256,
    ).digest()
    if not hmac.compare_digest(expected, digest):
        raise ValueError("MAC verification failed")
    return {"verified": True, "iterations": iterations, "salt": salt}


def parse_pfx(der, password=""):
    """Parse a PFX bundle and return its bags and MAC state."""
    if not isinstance(der, (bytes, bytearray)):
        raise ValueError("invalid PFX")
    if not isinstance(password, str):
        raise ValueError("invalid password")
    data = bytes(der)
    tag, body, end = _head(data, 0)
    if tag != 0x30:
        raise ValueError("invalid PFX")
    if end != len(data):
        raise ValueError("trailing DER")
    fields = _items(body)
    if len(fields) not in (2, 3):
        raise ValueError("invalid PFX")
    if fields[0][0] != 0x02:
        raise ValueError("invalid PFX version")
    version = _int_body(fields[0][1])
    if version != 3:
        raise ValueError("unsupported PFX version")
    if fields[1][0] != 0x30:
        raise ValueError("invalid authSafe")
    auth_safe = _content_info(fields[1][1], _DATA_OID)
    mac = None
    if len(fields) == 3:
        if fields[2][0] != 0x30:
            raise ValueError("invalid MacData")
        mac = _mac_data(fields[2][1], password, auth_safe)
    bags = []
    authenticated = _only(auth_safe, 0x30)
    for tag, value in _items(authenticated):
        if tag != 0x30:
            raise ValueError("invalid AuthenticatedSafe")
        contents = _content_info(value, _DATA_OID)
        bags.extend(_safe_contents(contents, 0))
    return {
        "version": version,
        "mac": mac,
        "bags": bags,
    }
