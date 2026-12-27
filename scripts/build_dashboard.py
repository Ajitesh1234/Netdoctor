"""Build examples/grafana-dashboard.json.

    python scripts/build_dashboard.py            # rewrite the file
    python scripts/build_dashboard.py --check    # exit 1 if it is stale (also enforced by tests/test_dashboard.py)

The dashboard targets Grafana 10+ and the metrics in docs/METRICS.md. tests/test_dashboard.py checks that every
query only uses metric and label names NetDoctor actually exports, so a rename cannot leave a panel on "No data".
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DS = {"type": "prometheus", "uid": "${DS_PROMETHEUS}"}
SEL = 'target=~"$target"'


def target(expr: str, legend: str = "", *, instant: bool = False, table: bool = False, ref: str = "A") -> dict:
    t = {"datasource": DS, "expr": expr, "legendFormat": legend, "refId": ref, "editorMode": "code"}
    if instant:
        t["instant"] = True
        t["range"] = False
    if table:
        t["format"] = "table"
    return t


def thresholds(*steps: tuple[str, float | None]) -> dict:
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for c, v in steps]}


def panel(
    pid: int,
    title: str,
    kind: str,
    x: int,
    y: int,
    w: int,
    h: int,
    targets: list[dict],
    *,
    unit: str = "",
    description: str = "",
    defaults: dict | None = None,
    options: dict | None = None,
    transformations: list | None = None,
) -> dict:
    p = {
        "id": pid,
        "title": title,
        "type": kind,
        "datasource": DS,
        "description": description,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": targets,
        "fieldConfig": {"defaults": {"unit": unit, **(defaults or {})}, "overrides": []},
        "options": options or {},
    }
    if transformations:
        p["transformations"] = transformations
    return p


def stat(pid, title, x, expr, *, unit="short", steps=None, description="", y=0, w=4):
    return panel(
        pid,
        title,
        "stat",
        x,
        y,
        w,
        4,
        [target(expr, instant=True)],
        unit=unit,
        description=description,
        defaults={"thresholds": thresholds(*(steps or [("green", None)])), "mappings": [], "noValue": "0"},
        options={
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "colorMode": "background",
            "graphMode": "none",
            "textMode": "value",
        },
    )


def series(pid, title, x, y, expr, legend, unit, *, description="", w=12, h=8, fill=10):
    return panel(
        pid,
        title,
        "timeseries",
        x,
        y,
        w,
        h,
        [target(expr, legend)],
        unit=unit,
        description=description,
        defaults={
            "custom": {
                "drawStyle": "line",
                "lineWidth": 1,
                "fillOpacity": fill,
                "showPoints": "never",
                "spanNulls": True,
            }
        },
        options={
            "legend": {"displayMode": "table", "placement": "bottom", "calcs": ["lastNotNull", "max"]},
            "tooltip": {"mode": "multi", "sort": "desc"},
        },
    )


HIDE = [
    {
        "id": "organize",
        "options": {"excludeByName": {"Time": True, "Value": True, "__name__": True, "job": True, "instance": True}},
    }
]


def build() -> dict:
    panels = [
        stat(
            1,
            "Targets failing",
            0,
            'count(netdoctor_target_status{status="failing"} == 1) or vector(0)',
            steps=[("green", None), ("red", 1)],
            description="Targets with at least one critical finding.",
        ),
        stat(
            2,
            "Targets degraded",
            4,
            'count(netdoctor_target_status{status="degraded"} == 1) or vector(0)',
            steps=[("green", None), ("orange", 1)],
            description="Reachable targets with at least one warning.",
        ),
        stat(
            3, "Targets healthy", 8, "sum(netdoctor_target_healthy) or vector(0)", steps=[("red", None), ("green", 1)]
        ),
        stat(
            4,
            "Monitor last success",
            12,
            "time() - max(netdoctor_last_success_timestamp_seconds)",
            unit="s",
            steps=[("green", None), ("orange", 120), ("red", 600)],
            description="Seconds since NetDoctor last completed a cycle. A growing value means the monitor itself is stuck or down.",
        ),
        stat(
            5,
            "Notifications failed (1h)",
            16,
            "sum(increase(netdoctor_notifications_failed_total[1h])) or vector(0)",
            steps=[("green", None), ("red", 1)],
            description="Webhook alerts that failed after all retries: people may not be getting paged.",
        ),
        stat(
            6,
            "Run errors (1h)",
            20,
            "sum(increase(netdoctor_run_errors_total[1h])) or vector(0)",
            steps=[("green", None), ("orange", 1)],
        ),
        panel(
            7,
            "Targets",
            "table",
            0,
            4,
            12,
            8,
            [target(f"netdoctor_target_status{{{SEL}}} == 1", instant=True, table=True)],
            description="Current status of each target.",
            defaults={"custom": {"align": "auto"}},
            options={"showHeader": True},
            transformations=HIDE,
        ),
        panel(
            8,
            "Active findings",
            "table",
            12,
            4,
            12,
            8,
            [target(f"netdoctor_finding{{{SEL}}}", instant=True, table=True)],
            description="Warning-or-worse findings right now; finding codes are documented in the README.",
            defaults={"custom": {"align": "auto"}},
            options={"showHeader": True},
            transformations=HIDE,
        ),
        panel(
            9,
            "Healthy over time",
            "state-timeline",
            0,
            12,
            24,
            6,
            [target(f"netdoctor_target_healthy{{{SEL}}}", "{{target}}")],
            description="Green = healthy, red = degraded or failing.",
            defaults={
                "mappings": [
                    {
                        "type": "value",
                        "options": {
                            "0": {"text": "UNHEALTHY", "color": "red"},
                            "1": {"text": "HEALTHY", "color": "green"},
                        },
                    }
                ],
                "thresholds": thresholds(("red", None), ("green", 1)),
                "custom": {"fillOpacity": 70},
            },
            options={
                "showValue": "never",
                "mergeValues": True,
                "legend": {"showLegend": False},
                "tooltip": {"mode": "single"},
            },
        ),
        series(
            10,
            "TCP connect time",
            0,
            18,
            f"netdoctor_tcp_connect_seconds{{{SEL}}}",
            "{{target}} :{{port}} {{family}}",
            "s",
            description="Average TCP handshake time per endpoint: the latency measure that needs no privileges.",
        ),
        series(11, "HTTP time to first byte", 12, 18, f"netdoctor_http_ttfb_seconds{{{SEL}}}", "{{target}}", "s"),
        series(
            12,
            "TCP loss ratio",
            0,
            26,
            f"netdoctor_tcp_loss_ratio{{{SEL}}}",
            "{{target}} :{{port}} {{family}}",
            "percentunit",
            description="Share of failed connection attempts (0 to 1).",
        ),
        series(
            13, "TCP jitter", 12, 26, f"netdoctor_tcp_jitter_seconds{{{SEL}}}", "{{target}} :{{port}} {{family}}", "s"
        ),
        series(14, "DNS resolution time", 0, 34, f"netdoctor_dns_resolution_seconds{{{SEL}}}", "{{target}}", "s"),
        series(15, "TLS handshake time", 12, 34, f"netdoctor_tls_handshake_seconds{{{SEL}}}", "{{target}}", "s"),
        panel(
            16,
            "Certificate expiry",
            "bargauge",
            0,
            42,
            24,
            6,
            [target(f"netdoctor_tls_cert_expiry_days{{{SEL}}}", "{{target}}", instant=True)],
            unit="d",
            description="Days until the served certificate expires (red below 7, orange below 14).",
            defaults={"thresholds": thresholds(("red", None), ("orange", 7), ("green", 14)), "min": 0, "max": 90},
            options={
                "orientation": "horizontal",
                "displayMode": "gradient",
                "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                "showUnfilled": True,
            },
        ),
    ]
    return {
        "__inputs": [
            {
                "name": "DS_PROMETHEUS",
                "label": "Prometheus",
                "description": "Prometheus scraping NetDoctor's /metrics",
                "type": "datasource",
                "pluginId": "prometheus",
                "pluginName": "Prometheus",
            }
        ],
        "__requires": [
            {"type": "grafana", "id": "grafana", "name": "Grafana", "version": "10.0.0"},
            {"type": "datasource", "id": "prometheus", "name": "Prometheus", "version": "1.0.0"},
            *(
                {"type": "panel", "id": k, "name": k, "version": ""}
                for k in ("stat", "table", "timeseries", "state-timeline", "bargauge")
            ),
        ],
        "annotations": {"list": []},
        "description": "NetDoctor: connectivity and certificate health per target, plus the health of the monitor itself. Metric reference: docs/METRICS.md",
        "editable": True,
        "graphTooltip": 1,
        "links": [
            {
                "title": "NetDoctor on GitHub",
                "type": "link",
                "url": "https://github.com/Ajitesh1234/Netdoctor",
                "targetBlank": True,
            }
        ],
        "panels": panels,
        "refresh": "30s",
        "schemaVersion": 39,
        "tags": ["netdoctor", "network", "monitoring"],
        "templating": {
            "list": [
                {
                    "name": "target",
                    "label": "Target",
                    "type": "query",
                    "datasource": DS,
                    "query": {"query": "label_values(netdoctor_target_status, target)", "refId": "target"},
                    "definition": "label_values(netdoctor_target_status, target)",
                    "refresh": 2,
                    "includeAll": True,
                    "multi": True,
                    "allValue": ".*",
                    "current": {},
                    "sort": 1,
                }
            ]
        },
        "time": {"from": "now-6h", "to": "now"},
        "timepicker": {},
        "timezone": "browser",
        "title": "NetDoctor",
        "uid": "netdoctor-overview",
        "version": 1,
    }


def render() -> str:
    return json.dumps(build(), indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str]) -> int:
    path = ROOT / "examples" / "grafana-dashboard.json"
    if "--check" in argv:
        if not path.exists() or path.read_text(encoding="utf-8") != render():
            print("stale: run python scripts/build_dashboard.py")
            return 1
        return 0
    path.write_text(render(), encoding="utf-8", newline="\n")
    print("wrote", path.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
