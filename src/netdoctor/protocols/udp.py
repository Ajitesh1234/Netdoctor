"""UDP services: DNS, NTP, STUN, QUIC (HTTP/3) and SIP.

Every reply is matched against something random in the request, so stray or forged datagrams are
not mistaken for an answer.
"""

from __future__ import annotations

import os
import secrets
import socket
import struct
import time
from typing import cast

from .base import Outcome, ProbeError, UdpProbe, wrong

_NTP_EPOCH = 2_208_988_800
_STUN_COOKIE = 0x2112A442


def _dns_request() -> tuple[bytes, object]:
    qid = secrets.randbits(16)
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + b"\x00" + struct.pack("!HH", 2, 1), qid  # root NS


def _dns_parse(data: bytes, state: object) -> Outcome:
    if len(data) < 12:
        raise wrong("not a DNS reply")
    qid, flags = struct.unpack_from("!HH", data)
    if qid != state or not flags & 0x8000:
        raise wrong("not a reply to our DNS query")
    rcode = flags & 0xF
    if rcode == 2:
        raise ProbeError("server_error", "it answered SERVFAIL: it could not process the query")
    details = {"rcode": str(rcode), "recursion": "yes" if flags & 0x80 else "no"}
    if rcode == 5:  # normal for a server that only answers for its own domains
        details["note"] = "refused the test question"
    return Outcome(None, details)


def _ntp_request() -> tuple[bytes, object]:
    nonce = secrets.token_bytes(8)  # echoed back as the "originate" timestamp
    return b"\x23" + b"\x00" * 39 + nonce, (nonce, time.time())


def _ntp_parse(data: bytes, state: object) -> Outcome:
    received = time.time()
    nonce, sent = cast("tuple[bytes, float]", state)
    if len(data) < 48 or data[0] & 0x07 != 4 or data[24:32] != nonce:
        raise wrong("not a reply to our NTP request")
    stratum = data[1]
    if stratum == 0:
        raise ProbeError("server_error", f"the time server refused: {data[12:16].decode('ascii', 'replace')}")
    if data[0] >> 6 == 3 or stratum >= 16:
        raise ProbeError("server_error", "the time server says its own clock is not synchronised")
    t2, t3 = (s - _NTP_EPOCH + f / 2**32 for s, f in (struct.unpack_from("!II", data, o) for o in (32, 40)))
    offset = ((t2 - sent) + (t3 - received)) / 2
    return Outcome(None, {"stratum": str(stratum), "clock_offset_s": f"{offset:.3f}"})


def _stun_request() -> tuple[bytes, object]:
    txid = secrets.token_bytes(12)
    return struct.pack("!HHI", 0x0001, 0, _STUN_COOKIE) + txid, txid


def _stun_parse(data: bytes, state: object) -> Outcome:
    if len(data) < 20 or data[:2] != b"\x01\x01" or data[8:20] != state:
        raise wrong("not a reply to our STUN request")
    details: dict[str, str] = {}
    offset = 20
    while offset + 4 <= len(data):
        kind, length = struct.unpack_from("!HH", data, offset)
        value = data[offset + 4 : offset + 4 + length]
        if kind == 0x0020 and len(value) in (8, 20):
            port = struct.unpack_from("!H", value, 2)[0] ^ (_STUN_COOKIE >> 16)
            key = data[4:20]
            raw = bytes(a ^ b for a, b in zip(value[4:], key))
            family = socket.AF_INET if len(raw) == 4 else socket.AF_INET6
            address = socket.inet_ntop(family, raw)
            shown = f"[{address}]" if family == socket.AF_INET6 else address
            details["your_public_address"] = f"{shown}:{port}"
        offset += 4 + length + (-length % 4)
    return Outcome(None, details)


def _quic_request() -> tuple[bytes, object]:
    # A long-header packet with a reserved version forces a Version Negotiation reply (RFC 9000 6).
    dcid, scid = os.urandom(8), os.urandom(8)
    packet = b"\xc0" + bytes.fromhex("1a2a3a4a") + bytes([8]) + dcid + bytes([8]) + scid
    return packet.ljust(1200, b"\x00"), (dcid, scid)


def _quic_parse(data: bytes, state: object) -> Outcome:
    dcid, scid = cast("tuple[bytes, bytes]", state)
    echo = bytes([len(scid)]) + scid + bytes([len(dcid)]) + dcid
    if (
        len(data) < 5 + len(echo) + 4
        or not data[0] & 0x80
        or data[1:5] != b"\x00" * 4
        or data[5 : 5 + len(echo)] != echo
    ):
        raise wrong("not a QUIC version negotiation reply")
    rest = data[5 + len(echo) :]
    versions = [int.from_bytes(rest[i : i + 4], "big") for i in range(0, len(rest) - 3, 4)]
    names = {1: "v1", 0x6B3343CF: "v2"}
    known = [names[v] for v in versions if v in names]
    return Outcome(None, {"versions": ", ".join(known) or "draft/other only"})


def _sip_request() -> tuple[bytes, object]:
    token = secrets.token_hex(12)
    text = (
        "OPTIONS sip:netdoctor@invalid SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP netdoctor.invalid;branch=z9hG4bK{token};rport\r\n"
        "Max-Forwards: 70\r\n"
        f"From: <sip:netdoctor@netdoctor.invalid>;tag={token[:8]}\r\n"
        "To: <sip:netdoctor@invalid>\r\n"
        f"Call-ID: {token}@netdoctor.invalid\r\n"
        "CSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    )
    return text.encode("ascii"), token


def _sip_parse(data: bytes, state: object) -> Outcome:
    line = data.split(b"\r\n", 1)[0].decode("utf-8", "replace")
    if not line.startswith("SIP/2.0 "):
        raise wrong("not a SIP reply")
    code = line[8:11]
    # 501 means "I do not do OPTIONS", which still proves the server is working
    if code.isdigit() and int(code) >= 500 and code != "501":
        raise ProbeError("server_error", line[:200])
    return Outcome(line[:200])


DNS = UdpProbe(_dns_request, _dns_parse)
NTP = UdpProbe(_ntp_request, _ntp_parse)
STUN = UdpProbe(_stun_request, _stun_parse)
QUIC = UdpProbe(_quic_request, _quic_parse)
SIP = UdpProbe(_sip_request, _sip_parse)
