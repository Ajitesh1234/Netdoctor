"""NetDoctor: find out what is wrong with a website, server or connection, and whose fault it is."""

from __future__ import annotations

__version__ = "1.4.0"

from .api import audit, check_internet, diagnose, diagnose_async, list_protocols, scan_ports
from .config import Config
from .models import (
    AuditItem,
    ConnectionReport,
    Culprit,
    Finding,
    PortResult,
    ServiceResult,
    SessionReport,
    Severity,
    Status,
    TargetReport,
    Verdict,
)
from .netguard import BlockedTargetError
from .runner import run
from .watch import Watcher, WatchEvent, WatchSummary

__all__ = [
    "AuditItem",
    "BlockedTargetError",
    "Config",
    "ConnectionReport",
    "Culprit",
    "Finding",
    "PortResult",
    "ServiceResult",
    "SessionReport",
    "Severity",
    "Status",
    "TargetReport",
    "Verdict",
    "WatchEvent",
    "WatchSummary",
    "Watcher",
    "__version__",
    "audit",
    "check_internet",
    "diagnose",
    "diagnose_async",
    "list_protocols",
    "run",
    "scan_ports",
]
