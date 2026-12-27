"""The accuracy scorecard must cover broken and healthy situations, and report honestly."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "scorecard.py"


@pytest.fixture(scope="module")
def card():
    spec = importlib.util.spec_from_file_location("scorecard", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["scorecard"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def results(card):
    return card.run()


def test_it_covers_healthy_and_broken_situations(results):
    assert sum(r.expected == "none" for r in results) >= 10
    assert sum(r.expected != "none" for r in results) >= 18
    assert sum(r.kind == "live" for r in results) >= 12


def test_every_scenario_names_the_right_cause(results):
    assert [f"{r.name}: expected {r.expected}, got {r.got}" for r in results if not r.correct] == []


def test_a_wrong_answer_is_counted_as_wrong(card):
    bad = card.Result("x", "live", "website", "none", False)
    text = card.report([bad])
    assert "0 of 1" in text and "WRONG" in text
