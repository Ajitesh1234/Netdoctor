"""'Whose fault is it?' - reduce the findings to one culprit, a confidence level and evidence.

Pure logic: it reads a finished report (including any reference-site measurements) and does no
I/O. It says ``unknown`` rather than guess.
"""

from __future__ import annotations

from .models import Culprit, Finding, ReferenceResult, Severity, TargetReport, Verdict

_HEADLINES = {
    Culprit.NONE: "Nothing is wrong.",
    Culprit.YOUR_NETWORK: "The problem is on your side: your computer or internet connection.",
    Culprit.YOUR_DNS: "The problem is your DNS, the service that turns names into addresses.",
    Culprit.PATH: "The problem is probably somewhere between you and the server.",
    Culprit.WEBSITE: "The problem is with the website or server, not with you.",
    Culprit.UNKNOWN: "Something is wrong, but the evidence does not say on whose side.",
}
_ADVICE = {
    Culprit.NONE: "Nothing to do.",
    Culprit.YOUR_NETWORK: "Restart your router, check cables or Wi-Fi, or contact your internet provider.",
    Culprit.YOUR_DNS: "Change your DNS server to 1.1.1.1 or 8.8.8.8, or turn on encrypted DNS.",
    Culprit.PATH: "Try another network (mobile data is an easy test) or a VPN, and compare.",
    Culprit.WEBSITE: "There is nothing to fix on your side. Wait, or tell the site's owner.",
    Culprit.UNKNOWN: "Run the same check from another network to see which side changes.",
}

Judgement = tuple[Culprit, str]

_FIXED: dict[str, Judgement] = {
    "LOCAL_NO_IPV6": (Culprit.YOUR_NETWORK, "high"),
    "DNS_BLOCKED_LOCALLY": (Culprit.YOUR_DNS, "high"),
    "DNS_SLOW": (Culprit.YOUR_DNS, "medium"),
    "TCP_443_UNREACHABLE": (Culprit.WEBSITE, "low"),
    "IP_FAMILY_BROKEN": (Culprit.PATH, "low"),
    "SOME_ADDRESSES_DOWN": (Culprit.WEBSITE, "medium"),
    "ADDRESS_BECAME_PRIVATE": (Culprit.UNKNOWN, "low"),
    "ADDRESS_OUT_OF_SCOPE": (Culprit.UNKNOWN, "low"),
    "REDIRECT_OUT_OF_SCOPE": (Culprit.UNKNOWN, "low"),
    "REDIRECT_NOT_FOLLOWED": (Culprit.UNKNOWN, "low"),
    "TLS_CERT_EXPIRED": (Culprit.WEBSITE, "high"),
    "TLS_CERT_NOT_YET_VALID": (Culprit.UNKNOWN, "low"),  # most often a wrong clock on this computer
    "TLS_HOSTNAME_MISMATCH": (Culprit.WEBSITE, "high"),
    "TLS_SELF_SIGNED": (Culprit.WEBSITE, "high"),
    "TLS_CERT_INVALID": (Culprit.WEBSITE, "medium"),
    "TLS_EXPIRING_SOON": (Culprit.WEBSITE, "high"),
    "TLS_UNTRUSTED_ISSUER": (Culprit.UNKNOWN, "low"),  # incomplete chain, interception or old certificate store
    "TLS_INTERFERENCE": (Culprit.PATH, "low"),
    "TLS_HANDSHAKE_FAILED": (Culprit.WEBSITE, "low"),
    "HTTPS_UNAVAILABLE": (Culprit.WEBSITE, "medium"),
    "HTTP_SERVER_ERROR": (Culprit.WEBSITE, "high"),
    "HTTP_NOT_FOUND": (Culprit.WEBSITE, "high"),
    "HTTP_INSECURE_REDIRECT": (Culprit.WEBSITE, "high"),
    "HTTP_PRIVATE_REDIRECT": (Culprit.WEBSITE, "high"),
    "HTTP_LEGAL_BLOCK": (Culprit.WEBSITE, "medium"),
    "HTTP_FORBIDDEN": (Culprit.WEBSITE, "medium"),
    "HTTP_RATE_LIMITED": (Culprit.WEBSITE, "medium"),
    "HTTP_CLIENT_ERROR": (Culprit.WEBSITE, "medium"),
    "HTTP_FAILED": (Culprit.WEBSITE, "medium"),
    "SERVICE_REFUSED": (Culprit.WEBSITE, "medium"),
    "SERVICE_WRONG_PROTOCOL": (Culprit.WEBSITE, "medium"),
    "SERVICE_ERROR": (Culprit.WEBSITE, "high"),
    "SERVICE_NO_RESPONSE": (Culprit.WEBSITE, "medium"),
    "SERVICE_NO_REPLY": (Culprit.UNKNOWN, "low"),
    "SERVICE_NO_ENCRYPTION": (Culprit.WEBSITE, "high"),
    "CLOCK_SKEW": (Culprit.UNKNOWN, "low"),  # one server cannot say whose clock is wrong
}
# outbound ports that many internet providers and company networks block
_OFTEN_BLOCKED = {25, 135, 139, 445}
_LINK_CODES = {"TCP_HEAVY_LOSS", "TCP_PACKET_LOSS", "HIGH_LATENCY", "HIGH_JITTER", "ICMP_PACKET_LOSS"}


def _references_down(rep: TargetReport) -> bool:
    return bool(rep.reference) and not any(r.ok for r in rep.reference)


def _reference_summary(reference: list[ReferenceResult]) -> str:
    names = ", ".join(r.endpoint for r in reference)
    working = [r for r in reference if r.ok]
    if not working:
        return f"Other sites ({names}) cannot be reached either."
    avg = sum(r.avg_ms or 0.0 for r in working) / len(working)
    loss = max(r.loss_pct for r in working)
    return f"Other sites ({names}) are reachable: {avg:.0f} ms, {loss:g}% loss."


def _blocked_port(rep: TargetReport) -> int | None:
    """The port, if silence on it may just as well come from the user's own provider."""
    return next((r.port for r in rep.tcp if not r.ok and r.error_kind == "timeout" and r.port in _OFTEN_BLOCKED), None)


def _unreachable(rep: TargetReport) -> Judgement:
    kind = next((r.error_kind for r in rep.tcp if not r.ok), None)
    compared = any(r.ok for r in rep.reference)
    if kind == "refused":
        return Culprit.WEBSITE, "high" if compared else "medium"
    if not compared:
        return Culprit.UNKNOWN, "low"
    if kind == "unreachable":
        return Culprit.PATH, "medium"
    if _blocked_port(rep):
        return Culprit.UNKNOWN, "low"
    return Culprit.WEBSITE, "medium"


def _link(rep: TargetReport) -> Judgement:
    """Slow or lossy: compare with the reference sites to see if it is everywhere."""
    working = [r for r in rep.reference if r.ok]
    if not working:
        return Culprit.UNKNOWN, "low"
    target = max((r.avg_ms or 0.0 for r in rep.tcp if r.ok), default=0.0)
    lossy = any(r.loss_pct > 0 for r in working)
    slow = all((r.avg_ms or 0.0) > max(100.0, target / 2) for r in working)
    return (Culprit.YOUR_NETWORK, "medium") if lossy or slow else (Culprit.PATH, "medium")


def _judge(rep: TargetReport, finding: Finding) -> Judgement:
    code = finding.code
    public = rep.dns.public if rep.dns else []
    public_ok = any(r.ok for r in public)
    if code in _FIXED:
        return _FIXED[code]
    if code == "DNS_NXDOMAIN":
        confirmed = any(r.error_kind == "nxdomain" for r in public)
        return (Culprit.WEBSITE, "high") if confirmed else (Culprit.UNKNOWN, "low")
    if code == "DNS_SINKHOLE":
        return Culprit.YOUR_DNS, finding.confidence
    if code == "DNS_UNAVAILABLE":
        return (Culprit.YOUR_DNS, "high") if public_ok else (Culprit.UNKNOWN, "low")
    if code == "DNS_FAILED":
        if any(r.error_kind == "nodata" for r in public) and not public_ok:
            return Culprit.WEBSITE, "medium"
        if public_ok:
            return Culprit.YOUR_DNS, "medium"
        broken = any(r.error_kind == "rcode" for r in public)
        return (Culprit.WEBSITE, "medium") if broken else (Culprit.UNKNOWN, "low")
    if code == "DNS_TAMPERING_SUSPECTED":
        return Culprit.YOUR_DNS, finding.confidence
    if code == "TCP_UNREACHABLE":
        return _unreachable(rep)
    if code in _LINK_CODES:
        return _link(rep)
    if code == "SLOW_RESPONSE":
        fast = any(r.ok and (r.avg_ms or 0.0) < 250 for r in rep.tcp)
        return (Culprit.WEBSITE, "high") if fast else (Culprit.PATH, "low")
    return Culprit.UNKNOWN, "low"


def decide(rep: TargetReport) -> Verdict:
    """The single most likely culprit for ``rep`` (call after :func:`netdoctor.analysis.analyze`)."""
    problems = [f for f in rep.findings if f.severity >= Severity.WARNING]
    if not problems:
        return Verdict(Culprit.NONE, "high", _HEADLINES[Culprit.NONE], _ADVICE[Culprit.NONE])

    # a DNS answer proven wrong explains whatever failed after it
    target_answers = any(r.ok for r in rep.tcp)
    proof = {"high"} if target_answers else {"high", "medium"}
    top = next(
        (
            f
            for f in problems
            if (f.code == "DNS_TAMPERING_SUSPECTED" and f.confidence in proof)
            or (f.code == "DNS_SINKHOLE" and f.confidence == "high")
        ),
        problems[0],
    )
    # a reply from a public resolver proves the internet works, whatever happens to the reference addresses
    online = any(r.ok or r.rcode is not None for r in (rep.dns.public if rep.dns else []))
    if _references_down(rep) and not target_answers and not online:
        culprit, confidence = Culprit.YOUR_NETWORK, "high"
    else:
        culprit, confidence = _judge(rep, top)

    evidence = [f.message for f in problems[:3]]
    if rep.reference:
        evidence.append(_reference_summary(rep.reference))
    headline = _HEADLINES[culprit]
    advice = top.hint if culprit is Culprit.WEBSITE and top.hint else _ADVICE[culprit]
    if top.code == "DNS_NXDOMAIN" and culprit is Culprit.WEBSITE:
        # "the website is broken" would be wrong: there is no website at this name
        headline = "This address does not exist."
        advice = "Check the spelling. If it is right, the domain may be unregistered, expired or missing a DNS record."
    elif top.code == "TLS_CERT_NOT_YET_VALID":
        advice = (
            "Check your computer's clock (date and time) first. If they are right, the site's certificate is wrong."
        )
    elif top.code == "TCP_UNREACHABLE" and culprit is Culprit.UNKNOWN and _blocked_port(rep):
        advice = f"Many internet providers block port {_blocked_port(rep)}. Try from another network."
    return Verdict(culprit, confidence, headline, advice, evidence)
