"""Compare a run with an earlier ``--json`` report: what appeared, what went away, what got worse.

Only what both runs actually looked at is compared. Something that was not tested is never reported
as fixed, and a comparison that covers less than the baseline is called out by :func:`not_rechecked`.
"""

from __future__ import annotations

import codecs
import json
import re
from collections.abc import Mapping
from typing import Any

from .models import Change, TargetReport, to_plain
from .scrub import clean

MAX_BYTES = 20 * 1024 * 1024
_SECTIONS = {"findings": ("code", "severity"), "audit": ("id", "grade"), "ports": ("port", "state")}
_SEVERITY = {"warning": 1, "critical": 2}
_GRADE = {"warn": 1, "fail": 2}
_PAGE = ("hsts", "csp", "nosniff", "framing", "referrer", "server-version", "cookies")
_PROBES = ("cors", "http-trace", "security-txt")
_CERTIFICATE = ("certificate", "cert-key", "cert-signature", "chain-expiry", "cert-lifetime")
_TLS = ("sslv3", "old-tls", "tls1.2", "tls1.3", "weak-ciphers", "forward-secrecy", "pq-key-exchange")
_DNS = ("dnssec", "caa", "spf", "dmarc")
_MAIL = ("mta-sts", "tls-rpt")
_CONDITIONAL = ("headers", "cookies", "cert-key", "cert-signature", "chain-expiry", "cert-lifetime", *_MAIL)
# an "unknown" item on the left stands for everything on the right that is then missing
_COVERS = {
    "headers": (*_PAGE, *_PROBES, "https-redirect"),
    "certificate": _CERTIFICATE,
    "error-tls": (*_TLS, *_CERTIFICATE),
    "error-web": (*_PAGE, *_PROBES),
    "error-redirect": ("https-redirect",),
    "error-dns": _DNS,
    "error-mail": _MAIL,
    "error-audit": (*_TLS, *_CERTIFICATE, *_PAGE, *_PROBES, "https-redirect", *_DNS, *_MAIL),
}
_FINGERPRINT = re.compile(r"; SHA-256 ([0-9A-Fa-f:]{64,95}); names:")


def load(path: str) -> dict[str, dict[str, Any]]:
    """Read a saved JSON report into ``{target: report}``. Raises ``ValueError`` if it is not one."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("the file is too large")
        # PowerShell's ">" writes UTF-16
        utf16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        text = raw.decode("utf-16" if utf16 else "utf-8-sig")
        try:
            data = json.loads(text)
            if isinstance(data, dict) and "target" in data:  # JSON lines with a single report
                data = {"reports": [data]}
        except json.JSONDecodeError:  # JSON lines: one report on each
            data = {"reports": [json.loads(line) for line in text.split("\n") if line.strip()]}
        reports = data.get("reports") if isinstance(data, dict) else None
        if not isinstance(reports, list) or not reports or not all(_valid(r) for r in reports):
            raise ValueError("not a NetDoctor JSON report (make one with --json -o FILE)")
        clean(reports)
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"cannot use baseline {path}: {exc}") from exc
    return {r["target"]: r for r in reports}


def _valid(report: Any) -> bool:
    if not isinstance(report, dict) or not isinstance(report.get("target"), str):
        return False
    for section, (key, state) in _SECTIONS.items():
        rows = report.get(section, [])
        if not isinstance(rows, list):
            return False
        for row in rows:
            if (
                not isinstance(row, dict)
                or not isinstance(row.get(key), (str, int))
                or not isinstance(row.get(state), str)
            ):
                return False
    return isinstance(report.get("dns") or {}, dict)


def compared_sections(report: TargetReport, old: Mapping[str, Any]) -> list[str]:
    """The parts that both runs have, and so were compared."""
    both = [("audit", report.audit), ("ports", report.ports)]
    return ["findings", *(name for name, new in both if new and old.get(name))]


def not_rechecked(report: TargetReport, old: Mapping[str, Any]) -> list[str]:
    """Parts of the baseline that this run did not look at, or could not test."""
    missing = []
    # port warnings are listed under "audit" even when --audit was not used
    audited = any(not str(row["id"]).startswith("port-") for row in old.get("audit", []))
    if audited and not any(not i.id.startswith("port-") for i in report.audit):
        missing.append("the security audit")
    elif audited:
        now = {i.id: i.grade for i in report.audit}
        blocked = {covered for ident, grade in now.items() if grade == "unknown" for covered in _COVERS.get(ident, ())}
        lost = []
        for row in old["audit"]:
            ident = str(row["id"])
            if row["grade"] == "unknown" or ident.startswith("error-"):
                continue
            if ident in now:
                gone = now[ident] == "unknown"
            else:  # some checks only appear when there is something to say
                gone = ident in blocked or not (ident in _CONDITIONAL or ident.startswith("port-"))
            if gone:
                lost.append(ident)
        if lost:
            missing.append(", ".join(dict.fromkeys(lost)))
    if old.get("ports"):
        scanned = {p.port for p in report.ports}
        if not all(row["port"] in scanned for row in old["ports"]):
            missing.append("some or all of the ports")
    return missing


def _ranked(rows: list[dict[str, Any]], key: str, state: str, rank: Mapping[str, int]) -> dict[str, str]:
    """``{id: state}``; where an id appears more than once, the worst state wins."""
    found: dict[str, str] = {}
    for row in rows:
        ident, value = str(row[key]), row[state]
        if ident not in found or rank.get(value, 0) > rank.get(found[ident], 0):
            found[ident] = value
    return found


def _fingerprint(rows: list[dict[str, Any]]) -> str | None:
    for row in rows:
        if row["id"] == "certificate":
            match = _FINGERPRINT.search(str(row.get("detail", "")))
            if match:
                return match.group(1).lower()
    return None


def compare(report: TargetReport, old: Mapping[str, Any]) -> list[Change]:
    """What differs between ``old`` (one report from :func:`load`) and this run."""
    new = to_plain(report)
    changes: list[Change] = []

    before = _ranked(old.get("findings", []), "code", "severity", _SEVERITY)
    after = _ranked(new["findings"], "code", "severity", _SEVERITY)
    for code in sorted({*before, *after}):
        was, now = before.get(code), after.get(code)
        was = was if was in _SEVERITY else None
        now = now if now in _SEVERITY else None
        if was != now:
            worse = _SEVERITY.get(now or "", 0) > _SEVERITY.get(was or "", 0)
            changes.append(Change("finding", code, was, now, worse))

    if old.get("audit") and new["audit"]:
        before = _ranked(old["audit"], "id", "grade", _GRADE)
        after = _ranked(new["audit"], "id", "grade", _GRADE)
        for ident in sorted({*before, *after}):
            was, now = before.get(ident), after.get(ident)
            if was == now or (was is None and now not in _GRADE) or (now is None and was not in _GRADE):
                continue
            worse = _GRADE.get(now or "", 0) > _GRADE.get(was or "", 0)
            changes.append(Change("check", ident, was, now, worse))
        old_print, new_print = _fingerprint(old["audit"]), _fingerprint(new["audit"])
        if old_print and new_print and old_print != new_print:
            changes.append(Change("certificate", "certificate", old_print[:16], new_print[:16], False))

    before = {str(row["port"]): row["state"] for row in old.get("ports", [])}
    after = {str(row["port"]): row["state"] for row in new["ports"]}
    if before and after:
        for port in sorted(after, key=int):
            was, now = before.get(port), after[port]
            if was != now and "open" in (was, now):
                # a port the baseline never scanned cannot be called newly opened
                changes.append(Change("port", port, was or "not scanned", now, now == "open" and was is not None))

    old_addresses = (old.get("dns") or {}).get("addresses")
    if isinstance(old_addresses, list) and old_addresses and report.dns and report.dns.addresses:
        was_set, now_set = sorted(map(str, old_addresses)), sorted(report.dns.addresses)
        if was_set != now_set:
            changes.append(Change("address", "dns", ", ".join(was_set), ", ".join(now_set), False))
    return changes
