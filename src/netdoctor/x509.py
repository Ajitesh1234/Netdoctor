"""Read the few fields of an X.509 certificate that the audit grades. Standard library only.

This reads; it does not verify signatures or trust. Trust is left to :mod:`ssl`.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
from dataclasses import dataclass, field

_SIGNATURES = {
    "1.2.840.113549.1.1.2": "MD2-RSA",
    "1.2.840.113549.1.1.4": "MD5-RSA",
    "1.2.840.113549.1.1.5": "SHA1-RSA",
    "1.2.840.113549.1.1.14": "SHA224-RSA",
    "1.2.840.113549.1.1.11": "SHA256-RSA",
    "1.2.840.113549.1.1.12": "SHA384-RSA",
    "1.2.840.113549.1.1.13": "SHA512-RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.1": "SHA1-ECDSA",
    "1.2.840.10045.4.3.1": "SHA224-ECDSA",
    "1.2.840.10045.4.3.2": "SHA256-ECDSA",
    "1.2.840.10045.4.3.3": "SHA384-ECDSA",
    "1.2.840.10045.4.3.4": "SHA512-ECDSA",
    "1.2.840.10040.4.3": "SHA1-DSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
_CURVES = {
    "1.2.840.10045.3.1.1": 192,
    "1.3.132.0.33": 224,
    "1.2.840.10045.3.1.7": 256,
    "1.3.132.0.10": 256,
    "1.3.132.0.34": 384,
    "1.3.132.0.35": 521,
}
_EDWARDS = {"1.3.101.112": ("Ed25519", 256), "1.3.101.113": ("Ed448", 448)}


@dataclass
class Certificate:
    subject: str
    issuer: str
    self_issued: bool
    not_before: datetime.datetime
    not_after: datetime.datetime
    key_type: str
    key_bits: int
    signature: str
    sha256: str
    names: list[str] = field(default_factory=list)


class _Reader:
    """Walks one DER value's content. Every problem is a :class:`ValueError`."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def more(self) -> bool:
        return self.at < len(self.data)

    def peek(self) -> int:
        return self.data[self.at] if self.more() else -1

    def read(self, tag: int | None = None) -> tuple[int, bytes, bytes]:
        """Next value as (tag, content, whole encoding)."""
        start = self.at
        if start + 2 > len(self.data):
            raise ValueError("certificate is cut short")
        found, length = self.data[start], self.data[start + 1]
        at = start + 2
        if length & 0x80:
            size = length & 0x7F
            if not 1 <= size <= 4 or at + size > len(self.data):
                raise ValueError("bad length in certificate")
            length = int.from_bytes(self.data[at : at + size], "big")
            at += size
        if at + length > len(self.data):
            raise ValueError("certificate is cut short")
        if tag is not None and found != tag:
            raise ValueError("unexpected structure in certificate")
        self.at = at + length
        return found, self.data[at : at + length], self.data[start : at + length]

    def inside(self, tag: int = 0x30) -> _Reader:
        return _Reader(self.read(tag)[1])


def _oid(content: bytes) -> str:
    parts: list[int] = []
    value = 0
    for byte in content:
        value = (value << 7) | (byte & 0x7F)
        if value > 1 << 64:
            raise ValueError("bad object identifier")
        if not byte & 0x80:
            parts.append(value)
            value = 0
    if not parts:
        raise ValueError("empty object identifier")
    first = min(parts[0] // 40, 2)
    return ".".join(str(p) for p in (first, parts[0] - first * 40, *parts[1:]))


def _time(tag: int, content: bytes) -> datetime.datetime:
    text = content.decode("ascii")
    if tag == 0x17:  # UTCTime: two-digit year, 1950-2049
        text = ("19" if text[:2] >= "50" else "20") + text
    elif tag != 0x18:
        raise ValueError("bad date in certificate")
    return datetime.datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc)


def _name(content: bytes) -> str:
    """Common name, or the organisation when there is none."""
    found: dict[str, str] = {}
    rdns = _Reader(content)
    while rdns.more():
        attributes = rdns.inside(0x31)
        while attributes.more():
            attribute = attributes.inside()
            oid = _oid(attribute.read(0x06)[1])
            tag, value, _ = attribute.read()
            found[oid] = value.decode("utf-16-be" if tag == 0x1E else "utf-8", "replace")
    return found.get("2.5.4.3") or found.get("2.5.4.10") or ""


def _key(spki: _Reader) -> tuple[str, int]:
    algorithm = spki.inside()
    oid = _oid(algorithm.read(0x06)[1])
    bits = spki.read(0x03)[1]
    if oid in ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"):
        modulus = _Reader(bits[1:]).inside().read(0x02)[1]
        return "RSA", int.from_bytes(modulus, "big").bit_length()
    if oid == "1.2.840.10045.2.1":
        curve = _oid(algorithm.read(0x06)[1])
        return "EC", _CURVES.get(curve, 0)
    return _EDWARDS.get(oid, (_SIGNATURES.get(oid, oid), 0))


def _alternative_names(extensions: _Reader) -> list[str]:
    names: list[str] = []
    while extensions.more():
        extension = extensions.inside()
        oid = _oid(extension.read(0x06)[1])
        if extension.peek() == 0x01:  # "critical" flag
            extension.read()
        value = extension.read(0x04)[1]
        if oid != "2.5.29.17":
            continue
        general = _Reader(value).inside()
        while general.more():
            tag, content, _ = general.read()
            if tag == 0x82:
                names.append(content.decode("ascii", "replace"))
            elif tag == 0x87 and len(content) in (4, 16):
                names.append(str(ipaddress.ip_address(content)))
    return names


def parse(der: bytes) -> Certificate:
    """Raise :class:`ValueError` if ``der`` is not a readable certificate."""
    outer = _Reader(der).inside()
    tbs = outer.inside()
    signature = _oid(outer.inside().read(0x06)[1])
    outer.read(0x03)
    if tbs.peek() == 0xA0:  # version
        tbs.read()
    tbs.read(0x02)  # serial number
    tbs.read(0x30)  # signature algorithm (repeated)
    issuer = tbs.read(0x30)[1]
    validity = tbs.inside()
    not_before = _time(*validity.read()[:2])
    not_after = _time(*validity.read()[:2])
    subject = tbs.read(0x30)[1]
    key_type, key_bits = _key(tbs.inside())
    names: list[str] = []
    while tbs.more():
        tag, content, _ = tbs.read()
        if tag == 0xA3:
            names = _alternative_names(_Reader(content).inside())
    return Certificate(
        subject=_name(subject),
        issuer=_name(issuer),
        self_issued=issuer == subject,
        not_before=not_before,
        not_after=not_after,
        key_type=key_type,
        key_bits=key_bits,
        signature=_SIGNATURES.get(signature, signature),
        sha256=hashlib.sha256(der).hexdigest(),
        names=names,
    )
