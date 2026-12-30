"""TLS handshake with full certificate and hostname verification.

IP-literal targets are verified against IP subjectAltName entries (no SNI is sent).
"""

from __future__ import annotations

import ssl
import time
from typing import Any, cast

from .. import netguard
from ..models import TlsResult
from .util import classify_exception, ms, short_error


def _flatten_name(rdns: object) -> str | None:
    pairs = {k: v for rdn in (rdns or ()) for k, v in rdn}  # type: ignore[attr-defined]
    return pairs.get("commonName") or pairs.get("organizationName")


def _iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def tls_result_from(
    outcome: ssl.SSLSocket | BaseException, *, started: float | None = None, port: int = 443
) -> TlsResult:
    """Describe a finished handshake (the wrapped socket) or a failed one (the exception)."""
    if isinstance(outcome, BaseException):
        return TlsResult(False, port=port, error=short_error(outcome), error_kind=classify_exception(outcome))
    cert = cast("dict[str, Any]", outcome.getpeercert() or {})
    cipher = outcome.cipher()
    not_after = ssl.cert_time_to_seconds(cert["notAfter"]) if "notAfter" in cert else None
    not_before = ssl.cert_time_to_seconds(cert["notBefore"]) if "notBefore" in cert else None
    return TlsResult(
        True,
        port=port,
        handshake_ms=None if started is None else ms(time.perf_counter() - started),
        version=outcome.version(),
        cipher=cipher[0] if cipher else None,
        subject=_flatten_name(cert.get("subject")),
        issuer=_flatten_name(cert.get("issuer")),
        not_before=_iso(not_before) if not_before else None,
        not_after=_iso(not_after) if not_after else None,
        days_to_expiry=round((not_after - time.time()) / 86400, 1) if not_after else None,
        san=[v for k, v in cert.get("subjectAltName", ()) if k in ("DNS", "IP Address")],
    )


def check_tls(
    host: str, port: int, timeout: float, ca_bundle: str | None = None, limits: netguard.Limits = netguard.UNLIMITED
) -> TlsResult:
    ctx = ssl.create_default_context(cafile=ca_bundle)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    start = time.perf_counter()
    try:
        with (
            netguard.create_connection(host, port, timeout, limits) as sock,
            ctx.wrap_socket(sock, server_hostname=host) as tls,
        ):
            return tls_result_from(tls, started=start, port=port)
    except netguard.BlockedTargetError as exc:
        return TlsResult(False, port=port, error=str(exc), error_kind=netguard.blocked_kind(exc) or "blocked")
    except Exception as exc:  # noqa: BLE001
        return tls_result_from(exc, port=port)
