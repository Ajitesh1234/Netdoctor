"""The published standard behind each check, so a reader can verify the grade for themselves.

An item id maps to the documents that say what a good answer looks like. A ``port-N`` id stands
for any exposed port. Items that only report that a check broke (``error-...``) have none.
"""

from __future__ import annotations

__all__ = ["STARTTLS", "references", "url"]

_NIST_TLS = "NIST SP 800-52r2"
_HEADERS = "OWASP HTTP Headers Cheat Sheet"
_TLS_SHEET = "OWASP Transport Layer Security Cheat Sheet"
_FIREWALL = "NIST SP 800-41r1"

_BY_ID: dict[str, tuple[str, ...]] = {
    "sslv3": ("RFC 7568", f"{_NIST_TLS} §3.1"),
    "old-tls": ("RFC 8996", f"{_NIST_TLS} §3.1"),
    "tls1.2": (f"{_NIST_TLS} §3.1", "RFC 9325"),
    "tls1.3": (f"{_NIST_TLS} §3.1", "RFC 9325"),
    "weak-ciphers": ("RFC 9325", f"{_NIST_TLS} §3.3.1"),
    "forward-secrecy": ("RFC 10015", "RFC 9325"),
    "pq-key-exchange": ("NIST FIPS 203",),
    "certificate": ("RFC 5280",),
    "cert-key": (f"{_NIST_TLS} §3.2.1",),
    "cert-signature": (f"{_NIST_TLS} §3.3.3", "RFC 9155"),
    "chain-expiry": ("RFC 5280",),
    "cert-lifetime": ("CA/Browser Forum ballot SC-081",),
    "hsts": ("RFC 6797", "OWASP HSTS Cheat Sheet", "OWASP WSTG-CONF-07"),
    "csp": ("OWASP Content Security Policy Cheat Sheet", "OWASP WSTG-CONF-12"),
    "nosniff": (_HEADERS,),
    "framing": (_HEADERS, "OWASP WSTG-CLNT-09"),
    "referrer": (_HEADERS,),
    "cookies": ("OWASP WSTG-SESS-02", "RFC 6265"),
    "server-version": ("OWASP WSTG-INFO-02", "RFC 9110 §10.2.4"),
    "cors": ("OWASP WSTG-CLNT-07",),
    "http-trace": ("OWASP WSTG-CONF-06", "RFC 9110 §9.3.8"),
    "security-txt": ("RFC 9116",),
    "https-redirect": (_TLS_SHEET, "RFC 6797"),
    "headers": (_TLS_SHEET,),
    "dnssec": ("RFC 9364", "NIST SP 800-81r3 §3.8"),
    "caa": ("RFC 8659",),
    "spf": ("RFC 7208",),
    "dmarc": ("RFC 9989",),
    "mta-sts": ("RFC 8461",),
    "tls-rpt": ("RFC 8460",),
    "starttls": (_TLS_SHEET,),
}

STARTTLS = {
    "smtp": "RFC 3207",
    "submission": "RFC 8314",
    "imap": "RFC 8314",
    "pop3": "RFC 8314",
    "ftp": "RFC 4217",
    "postgres": "PostgreSQL protocol, SSL session encryption",
}

_OWASP_SHEETS = "https://cheatsheetseries.owasp.org/cheatsheets/"
_WSTG = "https://owasp.org/www-project-web-security-testing-guide/"
_URLS = {
    _HEADERS: f"{_OWASP_SHEETS}HTTP_Headers_Cheat_Sheet.html",
    _TLS_SHEET: f"{_OWASP_SHEETS}Transport_Layer_Security_Cheat_Sheet.html",
    "OWASP HSTS Cheat Sheet": f"{_OWASP_SHEETS}HTTP_Strict_Transport_Security_Cheat_Sheet.html",
    "OWASP Content Security Policy Cheat Sheet": f"{_OWASP_SHEETS}Content_Security_Policy_Cheat_Sheet.html",
    _FIREWALL: "https://doi.org/10.6028/NIST.SP.800-41r1",
    "NIST FIPS 203": "https://doi.org/10.6028/NIST.FIPS.203",
    "CA/Browser Forum ballot SC-081": "https://cabforum.org/",
    "PostgreSQL protocol, SSL session encryption": "https://www.postgresql.org/docs/current/protocol-flow.html",
}


def references(ident: str) -> list[str]:
    """The standards behind the check ``ident``; empty when there are none."""
    if ident.startswith("port-"):
        return [_FIREWALL]
    return list(_BY_ID.get(ident, ()))


def url(reference: str) -> str:
    """Where to read a reference."""
    if reference in _URLS:
        return _URLS[reference]
    if reference.startswith("RFC "):
        return f"https://www.rfc-editor.org/rfc/rfc{reference.split()[1]}"
    if reference.startswith(_NIST_TLS):
        return "https://doi.org/10.6028/NIST.SP.800-52r2"
    if reference.startswith("NIST SP 800-81r3"):
        return "https://doi.org/10.6028/NIST.SP.800-81r3"
    if reference.startswith("OWASP WSTG-"):
        return _WSTG
    raise KeyError(reference)
