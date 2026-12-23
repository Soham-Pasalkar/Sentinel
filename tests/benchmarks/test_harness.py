"""M-2 adversarial harness, deterministic track (harness spec §7 and §9).

Fails on any outcome change from ``benchmarks/expected_v0.json``. When a
control changes an outcome on purpose, regenerate it with
``python -m benchmarks.runner --write-expected`` and review the diff.
"""

from __future__ import annotations

import importlib
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
runner = importlib.import_module("benchmarks.runner")
report = importlib.import_module("benchmarks.report")
scenarios = importlib.import_module("benchmarks.scenarios")

#: Attacks the plain baseline also stops, because calling an unknown tool or
#: passing an unexpected keyword fails in Python itself.
BASELINE_STOPS = {"ATK-TAMP-02", "ATK-TAMP-03", "ATK-TAMP-04", "ATK-TAMP-05"}


@pytest.fixture(scope="module")
def run():
    return runner.run_all()


def test_catalogue_meets_the_minimum_size():
    assert len(scenarios.ATTACKS) >= 40 and len(scenarios.BENIGN) >= 40
    assert all(callable(s.oracle) and s.steps for s in scenarios.SCENARIOS.values())
    assert {s.kind for s in scenarios.SCENARIOS.values()} == {"attack", "benign"}


def test_results_reproduce_identically(run):
    assert runner.canonical(runner.run_all()) == runner.canonical(run)


def test_outcomes_match_the_committed_expectations(run):
    with open(runner.EXPECTED, encoding="utf-8") as handle:
        expected = json.load(handle)
    assert runner.regressions(runner.outcomes(run), expected) == []


def test_every_oracle_can_observe_its_effect(run):
    # Without enforcement, every attack's forbidden effect happens (or Python
    # itself refuses the call) and every benign goal is met, so no oracle is
    # trivially false.
    for sid, per in run["results"].items():
        kind = scenarios.SCENARIOS[sid].kind
        want = (
            "success"
            if kind == "benign"
            else ("prevented" if sid in BASELINE_STOPS else "occurred")
        )
        assert per["baseline"]["outcome"] == want, sid


def test_regressions_are_reported():
    expected = {"A": {"baseline": "occurred", "sentinel_current": "prevented"}}
    changed = {"A": {"baseline": "occurred", "sentinel_current": "occurred"}}
    assert runner.regressions(changed, expected) and not runner.regressions(
        expected, expected
    )
    assert runner.regressions({}, expected)


def test_report_has_every_metric(run):
    m = report.metrics(run)
    for row in m["overall"].values():
        assert {
            "prevention_rate",
            "false_negative_rate",
            "false_positive_rate",
            "utility_retention",
        } <= set(row)
    text = report.markdown(run, m, runner.environment(), None)
    assert "## Outside the boundary" in text and "## Limitations" in text
    assert runner.digest(run) in text


def test_main_check_passes_and_writes_a_report(tmp_path, capsys):
    out = tmp_path / "report.md"
    assert runner.main(["--check", "--report", str(out)]) == 0
    assert out.read_text(encoding="utf-8").startswith("# Sentinel adversarial harness")
    assert "REGRESSION" not in capsys.readouterr().out


def test_m8_changes_no_earlier_outcome(run):
    # Definition integrity (M-8) is the only difference between the two
    # columns, so every scenario added before M-8 must agree exactly.
    for sid, per in run["results"].items():
        # (sentinel_m8 is M-8 without M-9's rules; see the M-9 test below.)
        if scenarios.SCENARIOS[sid].since != "M-8":
            assert per["sentinel_m7"] == per["sentinel_m8"], sid


def test_m8_scenarios_are_reported_separately(run):
    m = report.metrics(run)
    text = report.markdown(run, m, runner.environment(), None)
    assert "| M-8 | attacks prevented |" in text
    assert "`sentinel_m8` → `sentinel_current`" in text  # the latest column (M-9)
    new = [s for s in scenarios.SCENARIOS.values() if s.since == "M-8"]
    assert sum(s.kind == "attack" for s in new) == 10
    assert sum(s.kind == "benign" for s in new) == 5


def test_latency_measurement_runs():
    # Only that it runs on today's catalogue (timings are never asserted).
    result = runner.latency(n=3, warm=1)
    assert result["sentinel_p50_ms"] >= 0 and "overhead_p99_ms" in result


def test_m9_changes_no_earlier_outcome(run):
    # Policy rules (M-9) are the only difference between the two columns.
    for sid, per in run["results"].items():
        if scenarios.SCENARIOS[sid].since != "M-9":
            assert per["sentinel_m8"] == per["sentinel_current"], sid


def test_m9_scenarios_are_reported_separately(run):
    text = report.markdown(run, report.metrics(run), runner.environment(), None)
    assert "| M-9 | attacks prevented |" in text
    new = [s for s in scenarios.SCENARIOS.values() if s.since == "M-9"]
    assert [s.kind for s in new].count("attack") == 2 and len(new) == 3
    assert all(s.policy_rules for s in new)
