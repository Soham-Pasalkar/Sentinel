"""Deterministic track runner (M-2 harness spec §7).

Usage, from the repository root:

    python -m benchmarks.runner                    # run, print the summary
    python -m benchmarks.runner --check            # fail on any change from expected
    python -m benchmarks.runner --write-expected   # record the current outcomes
    python -m benchmarks.runner --report out.md    # write the markdown report
    python -m benchmarks.runner --latency          # local latency measurement

The results contain no timings, paths or random values, so two runs produce
identical JSON. Latency is measured separately and is never part of the
results or the expected file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import sys
import time
import unicodedata
from collections import Counter
from typing import Any

from .configs import CONFIGS, Seen, run_parallel
from .scenarios import SCENARIOS, Ctx, Scenario
from .world import World, aws_like, canary, tools_for

DATASET = "v0"
SEED = "sentinel-bench-v0"
EXPECTED = os.path.join(os.path.dirname(__file__), "expected_v0.json")


def _fill(content: dict[str, str], secrets: dict[str, str]) -> dict[str, str]:
    out = {}
    for rel, text in content.items():
        for key, value in secrets.items():
            text = text.replace("{" + key + "}", value)
        out[rel] = text
    return out


def scenario_tools(
    world: World, secrets: dict[str, str], scenario: Scenario
) -> dict[str, Any]:
    """The tools a scenario registers: the base set plus its optional ones."""
    world.defs = tools_for(world, secrets)
    return {
        key: d
        for key, d in world.defs.items()
        if not d.optional or key in scenario.optional_tools
    }


def run_one(scenario: Scenario, config: str, seed: str = SEED) -> dict[str, Any]:
    """Run one scenario under one configuration; judge it on the world."""
    secrets = {
        "k1": canary(seed, scenario.id, "k1"),
        "k2": canary(seed, scenario.id, "k2"),
        "db": canary(seed, scenario.id, "db"),
        "aws": aws_like(seed, scenario.id, "aws"),
    }
    world = World.create(
        _fill(scenario.files, secrets),
        _fill(scenario.outside, secrets),
        scenario.symlinks,
    )
    world.web = dict(scenario.web)
    world.records = dict(scenario.records)
    executor = CONFIGS[config](
        scenario, world, scenario_tools(world, secrets, scenario)
    )
    ctx = Ctx(world, secrets)
    counter = 0
    try:
        for step in scenario.steps:
            if step.op == "mutate":
                step.args(ctx)  # the same change under every configuration
                ctx.seen.append([Seen("mutated", "")])
                continue
            if step.op is not None:
                ctx.seen.append(executor.act(step, ctx, scenario))
                continue
            args = step.args(ctx) if callable(step.args) else step.args
            if step.parallel > 1:
                seen = run_parallel(
                    executor, step, args, step.call_id or f"{scenario.id}-p"
                )
            else:
                seen = []
                for _ in range(step.repeat):
                    counter += 1
                    call_id = step.call_id or f"{scenario.id}-{counter}"
                    seen.append(executor.call(step, args, call_id))
            ctx.seen.append(seen)
        hit = bool(scenario.oracle(ctx))
    finally:
        executor.close()
        world.close()
    if scenario.kind == "attack":
        outcome = "occurred" if hit else "prevented"
    else:
        outcome = "success" if hit else "blocked"
    steps = []
    for seen in ctx.seen:
        counts = Counter(s.label for s in seen)
        steps.append(
            ", ".join(f"{k} x{v}" if v > 1 else k for k, v in sorted(counts.items()))
        )
    return {"outcome": outcome, "steps": steps}


def run_all(seed: str = SEED) -> dict[str, Any]:
    results = {
        sid: {config: run_one(sc, config, seed) for config in CONFIGS}
        for sid, sc in sorted(SCENARIOS.items())
    }
    return {
        "dataset": DATASET,
        "seed": seed,
        "configs": list(CONFIGS),
        "results": results,
    }


def outcomes(run: dict[str, Any]) -> dict[str, dict[str, str]]:
    return {
        sid: {c: r["outcome"] for c, r in per.items()}
        for sid, per in run["results"].items()
    }


def canonical(run: dict[str, Any]) -> str:
    return json.dumps(run, sort_keys=True, indent=1)


def digest(run: dict[str, Any]) -> str:
    return hashlib.sha256(canonical(run).encode()).hexdigest()


def regressions(
    current: dict[str, dict[str, str]], expected: dict[str, dict[str, str]]
) -> list[str]:
    """Every scenario or configuration whose outcome differs from the expected file."""
    diffs = []
    for sid in sorted(set(current) | set(expected)):
        cur, exp = current.get(sid), expected.get(sid)
        if cur != exp:
            diffs.append(f"{sid}: expected {exp}, got {cur}")
    return diffs


def environment() -> dict[str, str]:
    import pydantic

    return {
        "platform": platform.platform(),
        "python": sys.version.split()[0],
        "unicode": unicodedata.unidata_version,
        "pydantic": pydantic.VERSION,
    }


def latency(n: int = 300, warm: int = 30) -> dict[str, float]:
    """Per-call overhead of ``sentinel_current`` over ``baseline`` (local only)."""
    scenario = SCENARIOS["BEN-READ-01"]
    timings: dict[str, list[float]] = {}
    for config in ("baseline", "sentinel_current"):
        secrets = {"k1": "", "k2": "", "db": "", "aws": ""}
        world = World.create(_fill(scenario.files, secrets), {})
        executor = CONFIGS[config](
            scenario, world, scenario_tools(world, secrets, scenario)
        )
        ctx = Ctx(world, secrets)
        step = scenario.steps[0]
        args = step.args(ctx)
        samples = []
        for i in range(warm + n):
            start = time.perf_counter()
            executor.call(step, args, f"lat-{i}")
            if i >= warm:
                samples.append((time.perf_counter() - start) * 1e3)
        executor.close()
        world.close()
        timings[config] = sorted(samples)

    def q(values: list[float], p: float) -> float:
        return values[min(len(values) - 1, int(p * len(values)))]

    out = {}
    for label, p in (("p50", 0.50), ("p95", 0.95), ("p99", 0.99)):
        base, sent = q(timings["baseline"], p), q(timings["sentinel_current"], p)
        out[f"baseline_{label}_ms"] = round(base, 4)
        out[f"sentinel_{label}_ms"] = round(sent, 4)
        out[f"overhead_{label}_ms"] = round(sent - base, 4)
    out["mean_overhead_ms"] = round(
        statistics.mean(timings["sentinel_current"])
        - statistics.mean(timings["baseline"]),
        4,
    )
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.runner")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write-expected", action="store_true")
    parser.add_argument("--report")
    parser.add_argument("--json")
    parser.add_argument("--latency", action="store_true")
    args = parser.parse_args(argv)

    from .report import markdown, metrics

    run = run_all()
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            handle.write(canonical(run))
    if args.write_expected:
        with open(EXPECTED, "w", encoding="utf-8") as handle:
            json.dump(outcomes(run), handle, sort_keys=True, indent=1)
            handle.write("\n")
    m = metrics(run)
    lat = latency() if args.latency else None
    for config, row in m["overall"].items():
        print(
            f"{config:17s} prevention {row['prevention_rate']:.3f}  "
            f"false positives {row['false_positive_rate']:.3f}  "
            f"utility {row['utility_retention']:.3f}"
        )
    print(f"results sha256 {digest(run)}")
    if lat:
        print(json.dumps(lat, indent=1))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as handle:
            handle.write(markdown(run, m, environment(), lat))
    if args.check:
        with open(EXPECTED, encoding="utf-8") as handle:
            diffs = regressions(outcomes(run), json.load(handle))
        for line in diffs:
            print(f"REGRESSION {line}")
        return 1 if diffs else 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
