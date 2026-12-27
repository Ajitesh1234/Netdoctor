"""Orchestration: run all checks for each target, concurrently and fault-isolated."""

from __future__ import annotations

import ipaddress
import logging
import platform
import socket
import time
import uuid
from collections.abc import Callable, Iterable
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from typing import TypeVar

from . import __version__, analysis, netenv, netguard, protocols, scrub, security, verdict
from .checks import dns as dns_check
from .checks import http as http_check
from .checks import icmp as icmp_check
from .checks import tcp as tcp_check
from .checks import tls as tls_check
from .checks import traceroute as trace_check
from .checks import verify as verify_check
from .checks.util import short_error
from .config import Config, split_endpoint
from .models import (
    AuditItem,
    HttpResult,
    IcmpResult,
    ReferenceResult,
    ServiceResult,
    SessionReport,
    Status,
    TargetReport,
    TcpResult,
    TlsResult,
    TracerouteResult,
)
from .target import Target, parse_target, parse_targets

log = logging.getLogger(__name__)
T = TypeVar("T")


def _result(future: Future[T], fallback: Callable[[str], T]) -> T:
    """Fetch a future's result; an unexpected bug in one check must not sink the run."""
    try:
        return future.result()
    except Exception as exc:
        log.exception("check crashed")
        return fallback(f"internal error: {short_error(exc)}")


def _representatives(addresses: list[str], limit: int) -> list[str]:
    """Up to ``limit`` IPv4 and ``limit`` IPv6 addresses, so one dead server cannot hide."""
    v4 = [a for a in addresses if ":" not in a]
    v6 = [a for a in addresses if ":" in a]
    return v4[:limit] + v6[:limit]


def _allowed(addresses: list[str], cfg: Config) -> list[str]:
    return [a for a in addresses if netguard.is_public(a)] if cfg.public_only else addresses


def _verification_port(target: Target) -> int | None:
    """The port on which a server can prove its name, or ``None`` if the target has no TLS to check."""
    if target.service is None:
        return target.tls_port or (443 if target.scheme is None else None)
    protocol = protocols.get(target.service)
    return (target.port or protocol.port) if protocol.implicit_tls else None


def _may_compare(rep: TargetReport, cfg: Config) -> bool:
    """Reference sites are third parties: skip them if disabled or the target is internal."""
    if not cfg.reference or not cfg.dns_compare:
        return False
    addresses = rep.dns.addresses if rep.dns else []
    return not addresses or any(ipaddress.ip_address(a).is_global for a in addresses)


def _measure_reference(cfg: Config) -> list[ReferenceResult]:
    def one(endpoint: str) -> ReferenceResult:
        address, port = split_endpoint(endpoint)
        r = tcp_check.probe(address, port, min(cfg.samples, 3), cfg.timeout)
        return ReferenceResult(endpoint, r.ok, r.avg_ms, r.loss_pct)

    with ThreadPoolExecutor(max_workers=len(cfg.reference)) as pool:
        return list(pool.map(one, cfg.reference))


def diagnose(target: Target | str, cfg: Config | None = None) -> TargetReport:
    """Run every enabled check against one target and return an analysed report."""
    cfg = cfg or Config()
    if isinstance(target, str):
        target = parse_target(target)
    started = time.perf_counter()
    rep = TargetReport(target=target.raw, host=target.host)
    rep.dns = dns_check.check_dns(target, cfg)

    if rep.dns.ok:
        addresses = _allowed(rep.dns.addresses, cfg)
        if len(addresses) != len(rep.dns.addresses):  # one private answer is enough, as in netguard
            raise netguard.refusal(target.host)
        rep.local_ipv4 = netenv.has_route(socket.AF_INET)
        rep.local_ipv6 = netenv.has_route(socket.AF_INET6)
        tls_port = _verification_port(target)
        if not target.is_ip and tls_port and analysis.dns_disagrees(rep.dns):
            answers = rep.dns.addresses + [a for r in rep.dns.public if r.ok for a in r.addresses]
            usable = [a for a in answers if rep.local_ipv6 or ":" not in a]
            usable = _allowed(usable, cfg)
            rep.dns.verified = verify_check.verify_addresses(target.host, usable, tls_port, cfg.timeout, cfg.ca_bundle)
        ipv4 = next((a for a in addresses if ":" not in a), None)
        with ThreadPoolExecutor(max_workers=24, thread_name_prefix="nd-check") as pool:
            tcp_futs = [
                pool.submit(tcp_check.probe, addr, port, cfg.samples, cfg.timeout)
                for port in target.tcp_ports
                for addr in _representatives(addresses, cfg.max_addresses)
            ]
            tls_fut = (
                pool.submit(
                    tls_check.check_tls, target.host, target.tls_port, cfg.timeout, cfg.ca_bundle, cfg.public_only
                )
                if target.tls_port
                else None
            )
            http_fut = None if target.service else pool.submit(http_check.check_http, target, cfg)
            service_fut = (
                pool.submit(
                    protocols.probe,
                    target.service,
                    target.host,
                    [a for a in addresses if rep.local_ipv6 or ":" not in a] or addresses,
                    target.port or protocols.get(target.service).port,
                    cfg.timeout,
                    cfg.ca_bundle,
                    target.path,
                )
                if target.service
                else None
            )
            icmp_fut = (
                pool.submit(icmp_check.check_icmp, ipv4, cfg.samples, cfg.timeout) if (cfg.icmp and ipv4) else None
            )
            trace_fut = pool.submit(trace_check.check_traceroute, ipv4, 20, 2.0) if (cfg.traceroute and ipv4) else None

            rep.tcp = [
                _result(f, lambda e: TcpResult(0, "?", "?", 0, 0, 100.0, error=e, error_kind="error")) for f in tcp_futs
            ]
            if tls_fut:
                rep.tls = _result(tls_fut, lambda e: TlsResult(False, error=e, error_kind="error"))
            if http_fut:
                rep.http = _result(http_fut, lambda e: HttpResult(False, error=e, error_kind="error"))
            if service_fut:
                name = target.service or ""
                rep.service = _result(
                    service_fut, lambda e: ServiceResult(name, False, "?", 0, error=e, error_kind="error")
                )
            if icmp_fut:
                rep.icmp = _result(icmp_fut, lambda e: IcmpResult(False, error=e))
            if trace_fut:
                rep.traceroute = _result(trace_fut, lambda e: TracerouteResult(False, error=e))

    analysis.analyze(rep, cfg, is_ip=target.is_ip)
    if rep.status is not Status.HEALTHY and _may_compare(rep, cfg):
        rep.reference = _measure_reference(cfg)
    rep.verdict = verdict.decide(rep)
    addresses = _allowed(rep.dns.addresses, cfg) if rep.dns else []
    if cfg.ports and addresses:
        address = next((a for a in addresses if rep.local_ipv6 or ":" not in a), addresses[0])
        rep.ports_address = address
        rep.ports = security.scan_ports(address, cfg.ports, cfg.timeout)
    if addresses and (cfg.audit or rep.ports):
        try:
            rep.audit = (security.run_audit(target, rep, cfg) if cfg.audit else []) + security.port_items(rep.ports)
        except Exception as exc:
            log.exception("security audit of %s failed", target.raw)
            failed = AuditItem(
                "error-audit", "audit", "unknown", "The audit could not be completed", type(exc).__name__
            )
            rep.audit = [failed, *security.port_items(rep.ports)]
    rep.duration_ms = round((time.perf_counter() - started) * 1000, 1)
    scrub.clean(rep)  # banners, headers and certificate names are chosen by the remote side
    return rep


def run(targets: Iterable[str], cfg: Config | None = None) -> SessionReport:
    """Diagnose several targets concurrently, preserving input order.

    Raises ``TargetError`` up-front if any target is invalid, before any traffic is sent.
    """
    cfg = cfg or Config()
    parsed = parse_targets(targets)
    with ThreadPoolExecutor(max_workers=min(cfg.workers, max(1, len(parsed)))) as pool:
        reports = list(pool.map(lambda t: diagnose(t, cfg), parsed))
    return SessionReport(
        tool_version=__version__,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        reports=reports,
        run_id=uuid.uuid4().hex,
        environment={"python": platform.python_version(), "platform": platform.platform(terse=True)},
    )
