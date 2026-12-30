"""Renderers: terminal text, Markdown and JSON. Pure functions; no I/O."""

from __future__ import annotations

import json
import re

from .models import (
    SCHEMA_VERSION,
    AuditItem,
    Change,
    ConnectionReport,
    Culprit,
    Finding,
    SessionReport,
    Severity,
    Status,
    TargetReport,
    to_plain,
)

_ICONS = {Severity.OK: "✔", Severity.INFO: "ℹ", Severity.WARNING: "⚠", Severity.CRITICAL: "✖"}
_ASCII = {Severity.OK: "[ OK ]", Severity.INFO: "[INFO]", Severity.WARNING: "[WARN]", Severity.CRITICAL: "[FAIL]"}
_COLORS = {Severity.OK: "32", Severity.INFO: "36", Severity.WARNING: "33", Severity.CRITICAL: "31"}
_STATUS_SEV = {Status.HEALTHY: Severity.OK, Status.DEGRADED: Severity.WARNING, Status.FAILING: Severity.CRITICAL}


def render_json(session: SessionReport) -> str:
    return json.dumps(to_plain(session), indent=2, ensure_ascii=False)


def render_json_line(rep: TargetReport, tool_version: str) -> str:
    """One report as one line. ASCII only, so that no console or line reader can mangle it."""
    head = {"schema_version": SCHEMA_VERSION, "tool_version": tool_version}
    return json.dumps({**head, **to_plain(rep)}, ensure_ascii=True) + "\n"


GRADE_SEVERITY = {
    "pass": Severity.OK,
    "info": Severity.INFO,
    "unknown": Severity.INFO,
    "warn": Severity.WARNING,
    "fail": Severity.CRITICAL,
}
_PLAIN_STATUS = {Status.HEALTHY: "Working", Status.DEGRADED: "Working, with problems", Status.FAILING: "Not working"}


def audit_text(item: AuditItem) -> str:
    untold = item.grade == "unknown" and not any(w in item.title for w in ("not tested", "not graded", "not be"))
    text = item.title + (" (not tested)" if untold else "")
    if item.detail:
        text += f": {item.detail}"
    return text + (f"  -> {item.fix}" if item.fix and item.grade in ("warn", "fail") else "")


def proof_lines(item: AuditItem) -> list[str]:
    """For a problem: what was seen and what it is measured against. Nothing for a passed check."""
    if item.grade not in ("warn", "fail"):
        return []
    lines = [f"evidence: {item.evidence}"] if item.evidence else []
    return lines + ([f"standard: {'; '.join(item.references)}"] if item.references else [])


def ports_text(rep: TargetReport) -> str:
    opened = ", ".join(f"{p.port} {p.service}".strip() for p in rep.ports if p.state == "open") or "none"
    others = [(n, sum(p.state == n for p in rep.ports)) for n in ("closed", "filtered")]
    where = f"on {rep.ports_address}, " if rep.ports_address else ""
    return f"{where}open: {opened}" + "".join(f"; {count} {name}" for name, count in others if count)


def change_text(c: Change) -> str:
    if c.kind == "certificate":
        what = "certificate replaced"
    elif c.kind == "address":
        what = "addresses"
    else:
        what = f"{c.kind} {c.id}"
    before = c.before or "not there"
    after = c.after or "gone"
    return f"{'WORSE  ' if c.worse else ''}{what}: {before} -> {after}"


def changes_title(rep: TargetReport) -> str:
    return "Changes since the baseline" if rep.changes else "No changes since the baseline"


def verdict_text(rep: TargetReport) -> str | None:
    v = rep.verdict
    if v is None or v.culprit is Culprit.NONE:
        return None
    return f"{v.headline} (confidence: {v.confidence})"


def explain_report(rep: TargetReport) -> str:
    """Plain language for people who do not want the technical detail."""
    out = [f"{rep.target}: {_PLAIN_STATUS[rep.status]}"]
    problem = next((f for f in rep.findings if f.severity >= Severity.WARNING), None)
    if rep.verdict and rep.verdict.culprit is not Culprit.NONE:
        out.append(f"  Whose problem: {verdict_text(rep)}")
        if problem:
            out.append(f"  Why: {problem.message}")
        out.append(f"  What to do: {rep.verdict.advice}")
    else:
        out.append("  Everything checked is fine.")
    failed = sum(i.grade == "fail" for i in rep.audit)
    warned = sum(i.grade == "warn" for i in rep.audit)
    if failed or warned:
        out.append(f"  Security: {failed} problem(s), {warned} warning(s). Run without --simple to see them.")
    if rep.changes is not None:
        out.append(f"  {changes_title(rep)}")
        out += [f"    {change_text(c)}" for c in rep.changes]
    return "\n".join(out)


def explain_connection(result: ConnectionReport) -> str:
    out = [result.verdict.headline]
    if result.verdict.advice and result.verdict.advice != "Nothing to do.":
        out.append(f"  What to do: {result.verdict.advice}")
    return "\n".join(out)


def render_connection(result: ConnectionReport, *, ascii_only: bool = False, color: bool = False) -> str:
    icons = _ASCII if ascii_only else _ICONS
    out = [explain_connection(result), ""]
    for item in result.items:
        sev = GRADE_SEVERITY[item.grade]
        out.append(f"  {_paint(icons[sev], sev, color)} {audit_text(item)}")
    return "\n".join(out) + "\n"


# ------------------------------------------------------------------ check summaries
def _fmt(v: float | None, unit: str = "ms") -> str:
    return "n/a" if v is None else f"{v:g} {unit}"


def check_lines(rep: TargetReport) -> list[tuple[Severity, str, str]]:
    """One ``(severity, label, detail)`` row per check performed."""
    rows: list[tuple[Severity, str, str]] = []
    tcp_dead = bool(rep.tcp) and not any(t.ok for t in rep.tcp)
    d = rep.dns
    if d:
        if d.ok:
            extra = ""
            pub = [r for r in d.public if r.ok]
            if d.public:
                extra = f"; {len(pub)}/{len(d.public)} public resolvers answered"
            detail = (
                "literal IP address" if d.skipped else f"{', '.join(d.addresses[:4])} ({_fmt(d.latency_ms)}){extra}"
            )
            rows.append((Severity.OK, "DNS", detail))
        else:
            rows.append((Severity.CRITICAL, "DNS", f"{d.error_kind}: {d.error}"))
    for tc in rep.tcp:
        label = f"TCP {tc.port}/{tc.family[-2:]}"
        no_route = tc.family == "ipv6" and rep.local_ipv6 is False
        resent = f", {tc.retransmits} resent" if tc.retransmits else ""
        if tc.ok:
            sev = Severity.WARNING if tc.loss_pct > 0 or tc.retransmits else Severity.OK
            rows.append(
                (
                    sev,
                    label,
                    f"{tc.address} avg {_fmt(tc.avg_ms)}, jitter {_fmt(tc.jitter_ms)}, loss {tc.loss_pct:g}% ({tc.successes}/{tc.attempts}){resent}",
                )
            )
        elif no_route:
            rows.append((Severity.INFO, label, f"{tc.address} not testable: your network has no IPv6"))
        else:
            rows.append((Severity.CRITICAL, label, f"{tc.address} {tc.error_kind}: {tc.error}"))
    if rep.service:
        sv = rep.service
        label = sv.protocol.upper()[:11]
        if sv.ok:
            extra = sv.banner or ", ".join(f"{k} {v}" for k, v in sv.details.items())
            secure = ", encrypted" if sv.encrypted else ""
            rows.append(
                (Severity.OK, label, f"responded in {_fmt(sv.response_ms)}{secure}{'; ' if extra else ''}{extra[:80]}")
            )
        else:
            sev = Severity.INFO if tcp_dead else Severity.CRITICAL
            rows.append((sev, label, f"{sv.error_kind}: {sv.error}"))
    if rep.tls:
        tl = rep.tls
        if tl.ok:
            rows.append(
                (
                    Severity.OK,
                    "TLS",
                    f"{tl.version}, {tl.issuer or 'unknown issuer'}, expires in {_fmt(tl.days_to_expiry, 'days')} (handshake {_fmt(tl.handshake_ms)})",
                )
            )
        else:
            sev = Severity.INFO if tcp_dead else Severity.CRITICAL
            rows.append((sev, "TLS", f"{'(follows from TCP failure) ' if tcp_dead else ''}{tl.error_kind}: {tl.error}"))
    if rep.http:
        h = rep.http
        if h.ok:
            sev = Severity.OK if (h.status or 0) < 400 else Severity.WARNING
            rows.append(
                (
                    sev,
                    "HTTP",
                    f"{h.status} {h.reason} via {h.scheme}, TTFB {_fmt(h.ttfb_ms)}, total {_fmt(h.total_ms)}, {len(h.hops)} request(s)",
                )
            )
        else:
            sev = Severity.INFO if tcp_dead else Severity.CRITICAL
            rows.append((sev, "HTTP", f"{'(follows from TCP failure) ' if tcp_dead else ''}{h.error_kind}: {h.error}"))
    if rep.icmp:
        ic = rep.icmp
        if not ic.available:
            rows.append((Severity.INFO, "ICMP", f"not run: {ic.error}"))
        elif ic.ok:
            sev = Severity.WARNING if (ic.loss_pct or 0) > 0 else Severity.OK
            rows.append((sev, "ICMP", f"avg {_fmt(ic.avg_ms)}, jitter {_fmt(ic.jitter_ms)}, loss {ic.loss_pct:g}%"))
        else:
            rows.append((Severity.INFO, "ICMP", ic.error or "no reply"))
    if rep.traceroute:
        tr = rep.traceroute
        if not tr.available:
            rows.append((Severity.INFO, "TRACE", f"not run: {tr.error}"))
        elif tr.ok:
            note = " (truncated)" if tr.truncated else ""
            rows.append((Severity.OK, "TRACE", f"{len(tr.hops)} hop(s){note}"))
        else:
            rows.append((Severity.INFO, "TRACE", tr.error or "failed"))
    return rows


# ------------------------------------------------------------------ text
def _paint(text: str, sev: Severity, color: bool) -> str:
    return f"\033[{_COLORS[sev]}m{text}\033[0m" if color else text


def render_text(session: SessionReport, *, ascii_only: bool = False, color: bool = False) -> str:
    icons = _ASCII if ascii_only else _ICONS
    out: list[str] = [f"NetDoctor {session.tool_version}  -  {session.generated_at}", ""]
    for rep in session.reports:
        sev = _STATUS_SEV[rep.status]
        badge = _paint(f"{icons[sev]} {rep.status.value.upper()}", sev, color)
        out.append(f"{rep.target}  {badge}  ({rep.duration_ms / 1000:.1f}s)")
        out.append(f"  {rep.summary}")
        if verdict_text(rep):
            out.append(f"  Verdict: {verdict_text(rep)}")
        out.append("")
        for csev, label, detail in check_lines(rep):
            out.append(f"  {_paint(icons[csev], csev, color)} {label:<11} {detail}")
        out.append("")
        out.append("  Findings:")
        for f in rep.findings:
            out.append(f"    {_paint(icons[f.severity], f.severity, color)} {f.message}")
            if f.hint:
                out.append(f"        -> {f.hint}")
        if rep.ports:
            out += ["", f"  Ports: {ports_text(rep)}"]
        if rep.audit:
            out += ["", "  Security audit:"]
            for item in rep.audit:
                sev = GRADE_SEVERITY[item.grade]
                out.append(f"    {_paint(icons[sev], sev, color)} {audit_text(item)}")
                out += [f"        {line}" for line in proof_lines(item)]
        if rep.changes is not None:
            out += ["", f"  {changes_title(rep)}" + (":" if rep.changes else "")]
            out += [f"    {change_text(c)}" for c in rep.changes]
        if rep.traceroute and rep.traceroute.ok:
            out += ["", "  Traceroute:"] + [f"    {h}" for h in rep.traceroute.hops]
        out.append("")
    return "\n".join(out).rstrip() + "\n"


# ------------------------------------------------------------------ markdown
_MD_SPECIAL = re.compile(r"([\\`*_\[\]|])")


def _md_escape(s: str) -> str:
    """Text from a server or the command line must not turn into links, images, HTML or table cells."""
    s = _MD_SPECIAL.sub(r"\\\1", s.replace("\n", " "))
    return s.replace("<", "&lt;").replace(">", "&gt;")


def render_markdown(session: SessionReport) -> str:
    out = ["# NetDoctor Report", "", f"_Generated {session.generated_at} by NetDoctor {session.tool_version}_", ""]
    for rep in session.reports:
        heading = f"## {_md_escape(rep.target)} — {rep.status.value.upper()}"
        out += [heading, "", f"**Summary:** {_md_escape(rep.summary)}", ""]
        if verdict_text(rep):
            out += [f"**Verdict:** {_md_escape(verdict_text(rep) or '')}", ""]
        out += ["| Check | Result |", "| --- | --- |"]
        for sev, label, detail in check_lines(rep):
            out.append(f"| {label} | {_ICONS[sev]} {_md_escape(detail)} |")
        out += ["", "### Findings", ""]
        for f in rep.findings:
            out.append(_md_finding(f))
        if rep.ports:
            out += ["", "### Ports", "", _md_escape(ports_text(rep))]
        if rep.audit:
            out += ["", "### Security audit", ""]
            for i in rep.audit:
                out.append(f"- {_ICONS[GRADE_SEVERITY[i.grade]]} {_md_escape(audit_text(i))}")
                out += [f"    - {_md_escape(line)}" for line in proof_lines(i)]
        if rep.changes is not None:
            out += ["", f"### {changes_title(rep)}", ""]
            out += [f"- {_md_escape(change_text(c))}" for c in rep.changes]
        if rep.traceroute and rep.traceroute.ok:
            hops = [h.replace("```", "---") for h in rep.traceroute.hops]
            out += ["", "### Traceroute", "", "```text", *hops, "```"]
        out.append("")
    return "\n".join(out)


def _md_finding(f: Finding) -> str:
    line = f"- {_ICONS[f.severity]} **{f.severity.name}** `{f.code}` — {_md_escape(f.message)}"
    return line + (f"  \n  _Hint:_ {_md_escape(f.hint)}" if f.hint else "")
