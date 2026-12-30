"""SARIF 2.1.0 output, for code-scanning dashboards and CI systems.

Only confirmed problems are results. A check that could not be run is recorded as a tool
notification, and a problem that has gone since the baseline is listed in the run's properties:
many viewers raise an alert for every result, whatever its kind.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from . import standards
from .models import AuditItem, SessionReport, Severity, TargetReport, to_plain

SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
_HOMEPAGE = "https://github.com/Ajitesh1234/Netdoctor"
_GRADE_LEVEL = {"fail": "error", "warn": "warning"}
_SEVERITY_LEVEL = {Severity.WARNING: "warning", Severity.CRITICAL: "error"}


def _escape(text: str) -> str:
    """SARIF messages treat ``[text](target)`` as a link; server-supplied text must not make one."""
    return re.sub(r"([\\\[\]])", r"\\\1", text)


def _location(target: str) -> dict[str, Any]:
    slug = re.sub(r"\.{2,}", "_", re.sub(r"[^A-Za-z0-9._-]+", "_", target)).strip("._")[:80]
    digest = hashlib.sha256(target.encode("utf-8", "replace")).hexdigest()[:8]
    # viewers insist on a file path; this one stands for the target
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": f"netdoctor-targets/{slug or 'target'}-{digest}"},
            "region": {"startLine": 1},
        },
        "logicalLocations": [{"fullyQualifiedName": target, "kind": "resource"}],
    }


def _result(rep: TargetReport, rule: str, level: str, message: str, state: str | None) -> dict[str, Any]:
    digest = hashlib.sha256(f"{rep.target}\0{rule}".encode("utf-8", "replace")).hexdigest()[:32]
    result: dict[str, Any] = {
        "ruleId": rule,
        "level": level,
        "message": {"text": _escape(f"{rep.target}: {message}")},
        "locations": [_location(rep.target)],
        "partialFingerprints": {"netdoctorTarget/v1": digest, "primaryLocationLineHash": f"{digest}:1"},
    }
    if state:
        result["baselineState"] = state
    return result


def render_sarif(session: SessionReport) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    notes: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []

    def add(
        rep: TargetReport,
        rule: str,
        level: str,
        message: str,
        help_text: str,
        change_key: tuple[str, str],
        item: AuditItem | None = None,
    ) -> None:
        references = item.references if item else []
        if rule not in rules:
            rules[rule] = {"id": rule, "shortDescription": {"text": f"NetDoctor: {rule}"}}
            if references:
                rules[rule]["helpUri"] = standards.url(references[0])
                links = "; ".join(f"{r} ({standards.url(r)})" for r in references)
                help_text = f"{help_text} Standards: {links}".strip()
            if help_text:
                rules[rule]["help"] = {"text": _escape(help_text)}
        found = next((c for c in rep.changes or [] if (c.kind, c.id) == change_key), None)
        state = None
        section = "audit" if change_key[0] == "check" else "findings"
        if rep.changes is not None and section in rep.compared:
            state = "unchanged" if found is None else "new" if found.before is None else "updated"
        result = _result(rep, rule, level, message, state)
        if item:
            result["properties"] = {"evidence": item.evidence, "references": references}
        results.append(result)

    for rep in session.reports:
        for f in rep.findings:
            if f.severity in _SEVERITY_LEVEL:
                text = f.message + (f" {f.hint}" if f.hint else "")
                add(rep, f.code, _SEVERITY_LEVEL[f.severity], text, f.hint or "", ("finding", f.code))
        for item in rep.audit:
            text = item.title + (f": {item.detail}" if item.detail else "")
            if item.grade in _GRADE_LEVEL:
                text += f" Fix: {item.fix}" if item.fix else ""
                add(rep, f"audit/{item.id}", _GRADE_LEVEL[item.grade], text, item.fix, ("check", item.id), item)
            elif item.grade == "unknown":
                note = f"{rep.target}: not tested: {item.id}: {text}"
                notes.append({"level": "note", "message": {"text": _escape(note)}})
        changes += [{"target": rep.target, **to_plain(c)} for c in rep.changes or []]

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": "NetDoctor",
                "version": session.tool_version,
                "informationUri": _HOMEPAGE,
                "rules": list(rules.values()),
            }
        },
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notes}],
        "results": results,
    }
    if any(rep.changes is not None for rep in session.reports):
        run["properties"] = {"changesSinceBaseline": changes}
    return json.dumps({"$schema": SCHEMA_URI, "version": "2.1.0", "runs": [run]}, indent=2, ensure_ascii=False)
