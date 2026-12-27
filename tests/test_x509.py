"""The small certificate reader, checked against the ``cryptography`` library as ground truth."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import ipaddress
import random

import pytest

from netdoctor import x509

cryptography = pytest.importorskip("cryptography")
from cryptography import x509 as cx  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa  # noqa: E402

UTC = datetime.timezone.utc
START = datetime.datetime(2026, 4, 1, tzinfo=UTC)


def make_cert(key=None, subject="leaf.example.test", issuer=None, issuer_key=None, start=START, days=90, ca=False):
    key = key or ec.generate_private_key(ec.SECP256R1())
    signer = issuer_key or key
    algorithm = None if isinstance(signer, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    name = cx.Name([cx.NameAttribute(cx.NameOID.COMMON_NAME, subject)])
    builder = (
        cx.CertificateBuilder()
        .subject_name(name)
        .issuer_name(cx.Name([cx.NameAttribute(cx.NameOID.COMMON_NAME, issuer or subject)]))
        .public_key(key.public_key())
        .serial_number(cx.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + datetime.timedelta(days=days))
        .add_extension(cx.BasicConstraints(ca, None), critical=True)
    )
    if not ca:
        names = [cx.DNSName(subject), cx.DNSName("*." + subject), cx.IPAddress(ipaddress.ip_address("192.0.2.7"))]
        builder = builder.add_extension(cx.SubjectAlternativeName(names), critical=False)
    return builder.sign(signer, algorithm).public_bytes(serialization.Encoding.DER)


KEYS = {
    "rsa1024": (lambda: rsa.generate_private_key(65537, 1024), "RSA", 1024),
    "rsa3072": (lambda: rsa.generate_private_key(65537, 3072), "RSA", 3072),
    "p256": (lambda: ec.generate_private_key(ec.SECP256R1()), "EC", 256),
    "p384": (lambda: ec.generate_private_key(ec.SECP384R1()), "EC", 384),
    "ed25519": (ed25519.Ed25519PrivateKey.generate, "Ed25519", 256),
}


@pytest.mark.parametrize("name", KEYS)
def test_reads_what_cryptography_wrote(name):
    build, algorithm, bits = KEYS[name]
    der = make_cert(build())
    info = x509.parse(der)
    assert (info.key_type, info.key_bits) == (algorithm, bits)
    assert info.subject == "leaf.example.test" and info.issuer == "leaf.example.test" and info.self_issued
    assert info.not_before == START and info.not_after == START + datetime.timedelta(days=90)
    assert info.names == ["leaf.example.test", "*.leaf.example.test", "192.0.2.7"]
    assert info.sha256 == hashlib.sha256(der).hexdigest()
    expected = "Ed25519" if algorithm == "Ed25519" else ("SHA256-ECDSA" if name != "ed25519" else "")
    if name.startswith("rsa"):
        expected = "SHA256-RSA"
    assert info.signature == expected


@pytest.mark.parametrize("oid_end,expected", [(b"\x05", "SHA1-RSA"), (b"\x04", "MD5-RSA")])
def test_recognises_weak_signature_algorithms(oid_end, expected):
    der = make_cert(rsa.generate_private_key(65537, 2048))
    sha256_rsa = bytes.fromhex("2a864886f70d01010b")
    assert der.count(sha256_rsa) == 2  # inside and outside the signed part
    patched = der.replace(sha256_rsa, sha256_rsa[:-1] + oid_end)
    assert x509.parse(patched).signature == expected


def test_dates_after_2049_use_the_longer_form():
    der = make_cert(start=datetime.datetime(2049, 6, 1, tzinfo=UTC), days=400)
    assert x509.parse(der).not_after.year == 2050


def test_damaged_certificates_raise_value_error_only():
    der = make_cert()
    for cut in range(0, len(der), 3):
        with pytest.raises(ValueError):
            x509.parse(der[:cut])
    rng = random.Random(1)
    for _ in range(3000):
        data = bytearray(der)
        for _ in range(rng.randint(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        with contextlib.suppress(ValueError):
            x509.parse(bytes(data))
