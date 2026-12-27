"""The Grafana dashboard must match its generator and only query metrics/labels NetDoctor really exports."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest

from netdoctor.metrics import render_prometheus

ROOT = Path(__file__).resolve().parent.parent
PANEL_TYPES = {"stat", "table", "timeseries", "state-timeline", "bargauge"}


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def dashboard() -> dict:
    return json.loads((ROOT / "examples" / "grafana-dashboard.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def exported() -> dict[str, set[str]]:
    """{metric name: label names} from real renderer output covering every check and the watch counters."""
    gen = _load("gen_docs")
    text = render_prometheus(gen._sample_session(), runs=1, errors=0, last_success_ts=1.0, notifications=(0, 0, 0))
    metrics: dict[str, set[str]] = {}
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        m = re.match(r"([a-z_:]+)(?:\{(.*)\})?\s", line)
        metrics.setdefault(m[1], set()).update(re.findall(r'(\w+)="', m[2] or ""))
    return metrics


def test_committed_dashboard_matches_its_generator():
    assert _load("build_dashboard").main(["--check"]) == 0, "run: python scripts/build_dashboard.py"


def test_structure_is_importable(dashboard):
    assert dashboard["uid"] == "netdoctor-overview" and dashboard["schemaVersion"] >= 36
    assert dashboard["__inputs"][0]["name"] == "DS_PROMETHEUS" and dashboard["__inputs"][0]["pluginId"] == "prometheus"
    ids = [p["id"] for p in dashboard["panels"]]
    assert len(ids) == len(set(ids)) and len(ids) >= 12
    for p in dashboard["panels"]:
        assert p["type"] in PANEL_TYPES and p["title"] and p["targets"]
        assert p["datasource"]["uid"] == "${DS_PROMETHEUS}"
        for t in p["targets"]:
            assert t["expr"].strip() and t["refId"] and t["datasource"]["uid"] == "${DS_PROMETHEUS}"
    required = {r["id"] for r in dashboard["__requires"] if r["type"] == "panel"}
    assert {p["type"] for p in dashboard["panels"]} <= required


def test_panels_fit_the_grid_and_do_not_overlap(dashboard):
    boxes = [(p["id"], p["gridPos"]) for p in dashboard["panels"]]
    for pid, g in boxes:
        assert g["x"] >= 0 and g["y"] >= 0 and g["w"] > 0 and g["h"] > 0 and g["x"] + g["w"] <= 24, (
            f"panel {pid} leaves the 24-column grid"
        )
    for i, (a_id, a) in enumerate(boxes):
        for b_id, b in boxes[i + 1 :]:
            overlap = (
                a["x"] < b["x"] + b["w"]
                and b["x"] < a["x"] + a["w"]
                and a["y"] < b["y"] + b["h"]
                and b["y"] < a["y"] + a["h"]
            )
            assert not overlap, f"panels {a_id} and {b_id} overlap"


def test_target_variable_is_defined_and_used(dashboard):
    var = dashboard["templating"]["list"][0]
    assert var["name"] == "target" and var["includeAll"] and var["multi"] and var["allValue"] == ".*"
    assert var["definition"] == "label_values(netdoctor_target_status, target)"
    assert any("$target" in t["expr"] for p in dashboard["panels"] for t in p["targets"])


def test_every_query_uses_only_metrics_that_netdoctor_exports(dashboard, exported):
    used = set()
    for p in dashboard["panels"]:
        for t in p["targets"]:
            used |= set(re.findall(r"\bnetdoctor_[a-z_]+", t["expr"]))
    used |= set(re.findall(r"\bnetdoctor_[a-z_]+", dashboard["templating"]["list"][0]["definition"]))
    assert used, "no netdoctor metrics referenced"
    assert used <= set(exported), f"dashboard queries unknown metrics: {sorted(used - set(exported))}"


def test_every_label_in_a_selector_or_legend_exists_on_that_metric(dashboard, exported):
    for p in dashboard["panels"]:
        for t in p["targets"]:
            for metric, selector in re.findall(r"\b(netdoctor_[a-z_]+)\{([^}]*)\}", t["expr"]):
                for label in re.findall(r"(\w+)\s*(?:=~|!=|=)", selector):
                    assert label in exported[metric], (
                        f"panel {p['id']}: {metric} has no label {label!r} (has {sorted(exported[metric])})"
                    )
            metrics_in_expr = set(re.findall(r"\bnetdoctor_[a-z_]+", t["expr"]))
            legend_labels = set(re.findall(r"\{\{(\w+)\}\}", t.get("legendFormat", "")))
            if legend_labels and len(metrics_in_expr) == 1:
                (metric,) = metrics_in_expr
                assert legend_labels <= exported[metric], (
                    f"panel {p['id']}: legend uses {sorted(legend_labels - exported[metric])} which {metric} lacks"
                )


def test_status_label_values_in_queries_are_real_statuses(dashboard):
    values = set()
    for p in dashboard["panels"]:
        for t in p["targets"]:
            values |= set(re.findall(r'status="(\w+)"', t["expr"]))
    assert values <= {"healthy", "degraded", "failing"}


def test_counters_are_wrapped_in_increase_not_graphed_raw(dashboard):
    for p in dashboard["panels"]:
        for t in p["targets"]:
            for counter in re.findall(r"\b(netdoctor_[a-z_]+_total)\b", t["expr"]):
                assert f"increase({counter}[" in t["expr"] or f"rate({counter}[" in t["expr"], (
                    f"{counter} must use increase()/rate()"
                )
