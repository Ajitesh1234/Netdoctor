"""Runtime configuration and diagnostic thresholds."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .netguard import Limits
from .scope import Scope


def split_endpoint(endpoint: str) -> tuple[str, int]:
    """``"1.1.1.1:443"`` or ``"[2606:4700::1111]:443"`` -> ``(address, port)``. IP literals only."""
    host, _, port = endpoint.rpartition(":")
    try:
        address, number = str(ipaddress.ip_address(host.strip("[]"))), int(port)
    except ValueError as exc:
        raise ValueError(f"reference endpoint must be IP:port, got {endpoint!r}") from exc
    if not 1 <= number <= 65535:
        raise ValueError(f"invalid port in reference endpoint {endpoint!r}")
    return address, number


@dataclass(frozen=True)
class Config:
    """All tunables for a diagnostic run. Immutable and safe to share across threads."""

    # --- probing behaviour -------------------------------------------------
    timeout: float = 5.0
    """Per-operation network timeout in seconds."""
    samples: int = 5
    """TCP connect samples per endpoint (used for latency, jitter and loss)."""
    workers: int = 4
    """Targets diagnosed concurrently."""
    max_redirects: int = 5
    icmp: bool = True
    traceroute: bool = False
    dns_compare: bool = True
    ca_bundle: str | None = None
    """PEM file of trusted CAs used *instead of* the system store (e.g. a corporate CA)."""
    resolvers: tuple[str, ...] = ("1.1.1.1", "8.8.8.8")
    """Public resolvers used to cross-check the system resolver."""
    max_addresses: int = 4
    """Addresses probed per IP family when a name has several."""
    reference: tuple[str, ...] = ("1.1.1.1:443", "8.8.8.8:443")
    """``IP:port`` endpoints compared against when a target has a problem; ``()`` disables."""
    audit: bool = False
    """Also run the security audit (TLS versions, HTTP headers, DNS records)."""
    ports: tuple[int, ...] = ()
    """TCP ports to check for being open; only scan hosts you may test."""
    public_only: bool = False
    """Refuse private and local addresses. Turn on when the target comes from someone else."""
    doh_servers: tuple[str, ...] = ()
    """RFC 8484 DNS-over-HTTPS endpoints (https:// URLs) for an encrypted cross-check."""
    scope: Scope | None = None
    """Only contact hosts allowed by this scope file (``Scope.load(path)``). Implies ``third_party=False``."""
    third_party: bool = True
    """``False`` contacts nobody but the targets and the system's own DNS: no public resolvers or reference sites."""
    target_host: str = ""
    """Set for each check by the runner, so that redirects cannot lead to a third party."""

    # --- diagnosis thresholds ---------------------------------------------
    latency_warn_ms: float = 250.0
    jitter_warn_ms: float = 30.0
    ttfb_warn_ms: float = 1500.0
    dns_warn_ms: float = 500.0
    cert_expiry_warn_days: int = 14

    @property
    def limits(self) -> Limits:
        return Limits(self.public_only, self.scope, self.target_host, self.third_party)

    def __post_init__(self) -> None:
        if self.scope is not None:
            object.__setattr__(self, "third_party", False)
        if not self.third_party:
            object.__setattr__(self, "dns_compare", False)
            object.__setattr__(self, "reference", ())
            object.__setattr__(self, "doh_servers", ())
        if self.timeout <= 0:
            raise ValueError("timeout must be > 0")
        if not 1 <= self.samples <= 50:
            raise ValueError("samples must be between 1 and 50")
        if not 1 <= self.workers <= 32:
            raise ValueError("workers must be between 1 and 32")
        if not 1 <= self.max_addresses <= 16:
            raise ValueError("max_addresses must be between 1 and 16")
        for endpoint in self.reference:
            split_endpoint(endpoint)
        if len(self.ports) > 1024 or not all(1 <= p <= 65535 for p in self.ports):
            raise ValueError("ports must be at most 1024 values between 1 and 65535")
        for url in self.doh_servers:
            if not url.startswith("https://"):
                raise ValueError(f"DoH server must be an https:// URL: {url!r}")
        if not 0 <= self.max_redirects <= 20:
            raise ValueError("max_redirects must be between 0 and 20")
