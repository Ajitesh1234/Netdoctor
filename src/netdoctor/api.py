"""The functions most programs need. Every one accepts :class:`Config` fields as keywords.

>>> import netdoctor
>>> report = netdoctor.diagnose("example.com")          # doctest: +SKIP
>>> print(report.explain())                             # doctest: +SKIP
"""

from __future__ import annotations

import asyncio
import dataclasses
import socket
from collections.abc import Iterable
from typing import Any

from . import local, netguard, protocols, runner, security
from .config import Config
from .models import ConnectionReport, PortResult, TargetReport
from .protocols.base import Protocol
from .scope import Scope
from .target import Target, parse_target


def _config(cfg: Config | None, options: dict[str, Any]) -> Config:
    ports = options.get("ports")
    if isinstance(ports, str):
        options["ports"] = security.parse_ports(ports)
    elif ports is not None:
        options["ports"] = tuple(ports)
    if not options:
        return cfg or Config()
    return dataclasses.replace(cfg or Config(), **options)


def diagnose(target: Target | str, cfg: Config | None = None, **options: Any) -> TargetReport:
    """Check one website or server and say what is wrong and whose problem it is."""
    return runner.diagnose(target, _config(cfg, options))


async def diagnose_async(target: Target | str, cfg: Config | None = None, **options: Any) -> TargetReport:
    """:func:`diagnose` for asyncio programs."""
    return await asyncio.to_thread(diagnose, target, cfg, **options)


def audit(target: Target | str, cfg: Config | None = None, **options: Any) -> TargetReport:
    """:func:`diagnose` plus the security audit (``report.audit``)."""
    return diagnose(target, cfg, **{**options, "audit": True})


def check_internet(cfg: Config | None = None, **options: Any) -> ConnectionReport:
    """Check this computer's own connection: IPv4, IPv6, DNS, captive portal, clock, proxy."""
    return local.check_internet(_config(cfg, options))


def scan_ports(
    host: str,
    ports: str | Iterable[int] = "common",
    timeout: float = 3.0,
    *,
    public_only: bool = False,
    scope: Scope | None = None,
) -> list[PortResult]:
    """Which TCP ports accept connections. Only scan hosts you are allowed to test."""
    wanted = security.parse_ports(ports) if isinstance(ports, str) else tuple(ports)
    name = parse_target(host).host
    limits = netguard.Limits(public_only, scope)
    if limits:
        address = netguard.resolve_allowed(name, 0, limits)[0]
    else:
        address = str(socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)[0][4][0])
    return security.scan_ports(address, wanted, timeout)


def list_protocols() -> list[Protocol]:
    """Every protocol that can be checked with ``name://host[:port]``."""
    return list(protocols.all_protocols())
