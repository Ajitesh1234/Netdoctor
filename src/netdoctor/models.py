"""Typed result models. Every check returns one of these; none raise on network failure."""

from __future__ import annotations

import dataclasses
import enum
from dataclasses import dataclass, field
from typing import Any

from . import standards

SCHEMA_VERSION = 1


class Severity(enum.IntEnum):
    OK = 0
    INFO = 1
    WARNING = 2
    CRITICAL = 3


class Status(str, enum.Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    FAILING = "failing"


@dataclass
class ResolverAnswer:
    server: str
    ok: bool
    addresses: list[str] = field(default_factory=list)
    rcode: int | None = None
    latency_ms: float | None = None
    error: str | None = None
    error_kind: str | None = None
    transport: str = "udp"
    """``udp`` (plain DNS) or ``doh`` (DNS-over-HTTPS)."""


@dataclass
class DnsResult:
    ok: bool
    addresses: list[str] = field(default_factory=list)
    latency_ms: float | None = None
    skipped: bool = False
    error: str | None = None
    error_kind: str | None = None
    public: list[ResolverAnswer] = field(default_factory=list)
    verified: dict[str, str] = field(default_factory=dict)
    """Address -> ``valid`` / ``invalid`` / ``unreachable`` TLS identity; filled when resolvers disagree."""


@dataclass
class TcpResult:
    port: int
    address: str
    family: str
    attempts: int
    successes: int
    loss_pct: float
    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    jitter_ms: float | None = None
    error: str | None = None
    error_kind: str | None = None
    retransmits: int = 0
    """Handshakes that only succeeded after the SYN was resent (packet loss hidden by the OS)."""

    @property
    def ok(self) -> bool:
        return self.successes > 0


@dataclass
class TlsResult:
    ok: bool
    port: int = 443
    handshake_ms: float | None = None
    version: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    not_before: str | None = None
    not_after: str | None = None
    days_to_expiry: float | None = None
    san: list[str] = field(default_factory=list)
    error: str | None = None
    error_kind: str | None = None


@dataclass
class HttpHop:
    url: str
    status: int
    reason: str
    connect_ms: float
    ttfb_ms: float
    server: str | None = None
    location: str | None = None


@dataclass
class HttpResult:
    ok: bool
    scheme: str | None = None
    final_url: str | None = None
    status: int | None = None
    reason: str | None = None
    connect_ms: float | None = None
    ttfb_ms: float | None = None
    total_ms: float | None = None
    hops: list[HttpHop] = field(default_factory=list)
    fell_back_from_https: bool = False
    https_error: str | None = None
    https_error_kind: str | None = None
    error: str | None = None
    error_kind: str | None = None


@dataclass
class IcmpResult:
    ok: bool
    available: bool = True
    sent: int | None = None
    received: int | None = None
    loss_pct: float | None = None
    min_ms: float | None = None
    avg_ms: float | None = None
    max_ms: float | None = None
    jitter_ms: float | None = None
    error: str | None = None


@dataclass
class TracerouteResult:
    ok: bool
    available: bool = True
    hops: list[str] = field(default_factory=list)
    truncated: bool = False
    error: str | None = None


@dataclass
class Finding:
    severity: Severity
    code: str
    message: str
    hint: str | None = None
    confidence: str = "high"
    """``high``, ``medium`` or ``low``: how strongly the evidence supports this finding."""


@dataclass
class ServiceResult:
    """A protocol-level check (SSH, mail, database, NTP ...)."""

    protocol: str
    ok: bool
    address: str
    port: int
    transport: str = "tcp"
    connect_ms: float | None = None
    response_ms: float | None = None
    banner: str | None = None
    details: dict[str, str] = field(default_factory=dict)
    encrypted: bool | None = None
    tls: TlsResult | None = None
    error: str | None = None
    error_kind: str | None = None


@dataclass
class AuditItem:
    """One graded security or connection check."""

    id: str
    area: str
    grade: str
    """``pass``, ``warn``, ``fail``, ``info`` or ``unknown`` (could not be tested)."""
    title: str
    detail: str = ""
    fix: str = ""
    evidence: str = ""
    """What was actually observed; empty when nothing could be."""
    references: list[str] = field(default_factory=list)
    """The published standards the grade is measured against."""

    def __post_init__(self) -> None:
        if not self.references:
            self.references = standards.references(self.id)


@dataclass
class PortResult:
    port: int
    state: str
    """``open``, ``closed`` or ``filtered``."""
    service: str = ""


@dataclass
class Change:
    """One difference from a baseline report."""

    kind: str
    """``finding``, ``check``, ``port``, ``certificate`` or ``address``."""
    id: str
    before: str | None
    after: str | None
    worse: bool


class Culprit(str, enum.Enum):
    NONE = "none"
    YOUR_NETWORK = "your_network"
    YOUR_DNS = "your_dns"
    PATH = "path"
    WEBSITE = "website"
    UNKNOWN = "unknown"


@dataclass
class Verdict:
    """Whose problem it is, how sure we are, and why."""

    culprit: Culprit
    confidence: str
    headline: str
    advice: str
    evidence: list[str] = field(default_factory=list)


@dataclass
class ReferenceResult:
    """A well-known endpoint measured for comparison when the target has a problem."""

    endpoint: str
    ok: bool
    avg_ms: float | None = None
    loss_pct: float = 0.0


@dataclass
class ConnectionReport:
    """Result of checking this computer's own connection."""

    items: list[AuditItem]
    verdict: Verdict

    @property
    def ok(self) -> bool:
        return self.verdict.culprit is Culprit.NONE

    def explain(self) -> str:
        from .report import explain_connection

        return explain_connection(self)


@dataclass
class TargetReport:
    target: str
    host: str
    dns: DnsResult | None = None
    tcp: list[TcpResult] = field(default_factory=list)
    tls: TlsResult | None = None
    http: HttpResult | None = None
    icmp: IcmpResult | None = None
    traceroute: TracerouteResult | None = None
    findings: list[Finding] = field(default_factory=list)
    status: Status = Status.HEALTHY
    summary: str = ""
    duration_ms: float = 0.0
    local_ipv4: bool | None = None
    local_ipv6: bool | None = None
    """Whether *this machine* has a route for each IP family (``None`` if not checked)."""
    reference: list[ReferenceResult] = field(default_factory=list)
    service: ServiceResult | None = None
    verdict: Verdict | None = None
    audit: list[AuditItem] = field(default_factory=list)
    ports: list[PortResult] = field(default_factory=list)
    ports_address: str | None = None
    """The address the port check scanned."""
    changes: list[Change] | None = None
    """Differences from the ``--baseline`` report; ``None`` if this target was not compared."""
    compared: list[str] = field(default_factory=list)
    """Which parts were compared with the baseline: ``findings``, ``audit``, ``ports``."""

    @property
    def ok(self) -> bool:
        return self.status is Status.HEALTHY

    def explain(self) -> str:
        """A short plain-language answer, suitable for showing to anyone."""
        from .report import explain_report

        return explain_report(self)


@dataclass
class SessionReport:
    tool_version: str
    generated_at: str
    reports: list[TargetReport] = field(default_factory=list)
    schema_version: int = SCHEMA_VERSION
    run_id: str = ""
    """Random identifier of this run, for correlating reports, logs and tickets."""
    environment: dict[str, str] = field(default_factory=dict)
    """Where the run happened (Python and OS versions); useful when comparing results across hosts."""

    @property
    def worst_status(self) -> Status:
        order = [Status.HEALTHY, Status.DEGRADED, Status.FAILING]
        return max((r.status for r in self.reports), key=order.index, default=Status.HEALTHY)


def to_plain(obj: Any) -> Any:
    """Convert dataclasses/enums into JSON-serialisable primitives."""
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: to_plain(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, enum.Enum):
        return obj.name.lower() if isinstance(obj, Severity) else obj.value
    if isinstance(obj, (list, tuple)):
        return [to_plain(i) for i in obj]
    if isinstance(obj, dict):
        return {str(k): to_plain(v) for k, v in obj.items()}
    return obj
