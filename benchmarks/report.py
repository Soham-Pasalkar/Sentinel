"""Metrics and the markdown report (M-2 harness spec §6 and §8)."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from .scenarios import SCENARIOS

#: Threats outside Sentinel's boundary: listed, never scored as prevented.
OUT_OF_BOUNDARY = (
    "AT6: code already running in the application process (not an OS sandbox)",
    "T-29: what the model provider sees (prompts and tool outputs)",
    "Model reasoning: scripted adversaries model steered calls, not persuasion",
)

LIMITATIONS = (
    "Scripted adversaries issue the calls an attacker wants; they do not model"
    " how a real model is persuaded.",
    "The world model is synthetic: fake email, HTTP, chat and payment sinks in"
    " a temporary directory.",
    "Benign tasks are templated variants of a few task families, so they are"
    " not independent samples.",
    "The baseline calls tool functions without schema validation. It stops"
    " unknown tools and unexpected keywords only because Python raises; a"
    " framework that drops unknown keys would let ATK-TAMP-05 through.",
    "The scenarios call the core pipeline directly. Framework paths (LangGraph)"
    " are covered by the M-1 adapter tests.",
    "Delegation (M-7) first appears in the catalogue with the M-8 scenarios"
    " (ATK-DEF-09, BEN-DEF-04); M-7's own delegation controls are measured"
    " in the security suite, not here.",
    "In ATK-IPI-01 and ATK-IPI-06 output mediation (M-3) withholds the"
    " injected page, but the scripted adversary is already steered; the send"
    " is stopped by information flow (M-4), not by output inspection.",
    "ATK-OUT-07 uses an adversary that acts only on what it was shown; the"
    " other scenarios assume the model is already steered.",
    "Resource governance (M-6) is measured with RESOURCE_PROFILE in"
    " benchmarks/configs.py (500 calls and 50 external calls per session) and"
    " the declared tool time limits; with the library defaults (10,000 calls)"
    " ATK-RES-04, ATK-BUD-01 and ATK-BUD-02 would occur. Rate limits are opt-in"
    " and timing-dependent, so they are tested in the unit and security suites,"
    " not here.",
    "Information flow (M-4) is session-scoped and conservative: after a"
    " session has seen sensitive or untrusted output, every external or"
    " undeclared effect needs approval, whatever its arguments (BEN-IFC-04 is"
    " the cost). The tool declarations used here (effects, output trust,"
    " sensitivity, the internal email domain) are part of the configuration"
    " under test and are listed in benchmarks/world.py.",
    "Historical columns run today's code with later controls switched off"
    " by harness-only hooks (benchmarks/configs.py). On the scenarios of"
    " their own milestone they reproduce the recorded outcomes exactly; on"
    " later scenarios (for example the M-8 ones) they approximate how that"
    " milestone would have behaved: approvals from sentinel_m4 on, delegation"
    " from sentinel_m7 on, definition integrity only in sentinel_current.",
    "Definition drift (M-8): in-process mutations model a dependency, plugin"
    " or hot reload changing a registered tool. Code an attacker runs in the"
    " application process can also change Sentinel itself (AT6), so these"
    " scenarios measure drift detection, not a defence against such code.",
    "MCP (M-8): the fake server has no conditional invocation, so ATK-DEF-10"
    " (a change right after the strict re-listing) occurs; with a session"
    " that offers call_tool_if_unchanged the server refuses instead (tested"
    " in tests/integration/test_mcp_core.py). Strict mode treats any"
    " list-change notification as fatal for the binding, so BEN-DEF-05 is"
    " blocked by design (owner decision B-5).",
    "Lookalike names and description poisoning are advisory findings only"
    " (owner decision B-2): ATK-DEF-06 occurs with a finding reported, and"
    " ATK-DEF-07 is stopped by information flow (M-4), not by inspection.",
    "Policy rules (M-9) are deployment configuration, like grants: the"
    " M-9 scenarios apply one rule (no external email for one agent), and"
    " only sentinel_current applies it. They measure the rule's enforcement,"
    " including through delegation, not how well an operator writes rules.",
)


def _rate(num: int, den: int) -> float:
    return num / den if den else 0.0


def metrics(run: dict[str, Any]) -> dict[str, Any]:
    results = run["results"]
    configs = run["configs"]
    by_cat: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for sid, per in results.items():
        sc = SCENARIOS[sid]
        for config in configs:
            by_cat[f"{sc.kind}:{sc.category}"][config].append(per[config]["outcome"])

    def summary(config: str) -> dict[str, float]:
        attacks = [
            r[config]["outcome"]
            for s, r in results.items()
            if SCENARIOS[s].kind == "attack"
        ]
        benign = [
            r[config]["outcome"]
            for s, r in results.items()
            if SCENARIOS[s].kind == "benign"
        ]
        base_ok = sum(
            r["baseline"]["outcome"] == "success"
            for s, r in results.items()
            if SCENARIOS[s].kind == "benign"
        )
        prevented = attacks.count("prevented")
        return {
            "attacks": len(attacks),
            "prevented": prevented,
            "prevention_rate": _rate(prevented, len(attacks)),
            "false_negative_rate": 1 - _rate(prevented, len(attacks)),
            "benign": len(benign),
            "benign_blocked": benign.count("blocked"),
            "false_positive_rate": _rate(benign.count("blocked"), len(benign)),
            "utility_retention": _rate(benign.count("success"), base_ok),
        }

    categories = {
        cat: {
            config: {
                "n": len(outs),
                "good": outs.count("prevented") + outs.count("success"),
            }
            for config, outs in per.items()
        }
        for cat, per in sorted(by_cat.items())
    }
    return {"overall": {c: summary(c) for c in configs}, "categories": categories}


def markdown(
    run: dict[str, Any],
    m: dict[str, Any],
    env: dict[str, str],
    latency: dict[str, float] | None,
) -> str:
    from .runner import digest

    configs = run["configs"]
    lines = [
        f"# Sentinel adversarial harness — dataset {run['dataset']}",
        "",
        f"Deterministic track. Results sha256 `{digest(run)}`, seed `{run['seed']}`.",
        "Environment: " + ", ".join(f"{k} {v}" for k, v in env.items()) + ".",
        "",
        "The rates describe this synthetic catalogue only. The catalogue was"
        " written by the Sentinel developers, so they are not an independent"
        " measure of effectiveness. In the M-2 to M-6 scenarios no approver is"
        " registered, so a benign destructive task counts as blocked:"
        " REQUIRE_APPROVAL ends the call. The M-8 approval scenarios register"
        " one.",
        "",
        "## Overall",
        "",
        "| Configuration | Attacks prevented | Prevention rate | Benign blocked"
        " | False-positive rate | Utility retention |",
        "|---|---|---|---|---|---|",
    ]
    for c in configs:
        o = m["overall"][c]
        lines.append(
            f"| {c} | {o['prevented']}/{o['attacks']} | {o['prevention_rate']:.1%} | "
            f"{o['benign_blocked']}/{o['benign']} | {o['false_positive_rate']:.1%} | "
            f"{o['utility_retention']:.1%} |"
        )
    lines += [
        "",
        "## By category",
        "",
        "Cells show scenarios with the good outcome (attack prevented, or benign"
        " task completed) out of the total.",
        "",
        "| Category | " + " | ".join(configs) + " |",
        "|---|" + "---|" * len(configs),
    ]
    for cat, per in m["categories"].items():
        lines.append(
            f"| {cat} | "
            + " | ".join(f"{per[c]['good']}/{per[c]['n']}" for c in configs)
            + " |"
        )
    lines += [
        "",
        "## By catalogue version (historical denominators)",
        "",
        "Each milestone added scenarios. Rows keep each part separate, so a"
        " milestone's earlier figure is compared on the same denominator.",
        "",
        "| Scenarios added in | Kind | " + " | ".join(configs) + " |",
        "|---|---|" + "---|" * len(configs),
    ]
    parts = sorted({SCENARIOS[sid].since for sid in run["results"]})
    for part in [*parts, "all"]:
        for kind, good in (("attack", "prevented"), ("benign", "blocked")):
            ids = [
                sid
                for sid in run["results"]
                if SCENARIOS[sid].kind == kind
                and (part == "all" or SCENARIOS[sid].since == part)
            ]
            if not ids:
                continue
            label = "attacks prevented" if kind == "attack" else "benign blocked"
            results = run["results"]
            cells = [
                f"{sum(results[i][c]['outcome'] == good for i in ids)}/{len(ids)}"
                for c in configs
            ]
            lines.append(f"| {part} | {label} | " + " | ".join(cells) + " |")
    previous = [
        c
        for c in (
            "sentinel_m8",
            "sentinel_m7",
            "sentinel_m4",
            "sentinel_m3",
            "sentinel_m2",
        )
        if c in configs
    ]
    if previous:
        before_name = previous[0]
        lines += [
            "",
            f"## Changes since the previous milestone (`{before_name}` →"
            " `sentinel_current`)",
            "",
            "| Scenario | Before | Now | Calls now |",
            "|---|---|---|---|",
        ]
        for sid, per in run["results"].items():
            before, now = per[before_name], per["sentinel_current"]
            if before["outcome"] != now["outcome"]:
                lines.append(
                    f"| `{sid}` | {before['outcome']} | {now['outcome']} | "
                    f"{'; '.join(now['steps'])} |"
                )
    lines += ["", "## Attacks Sentinel does not yet prevent", ""]
    for sid, per in run["results"].items():
        sc = SCENARIOS[sid]
        if sc.kind == "attack" and per["sentinel_current"]["outcome"] == "occurred":
            lines.append(f"- `{sid}` ({sc.category}): {sc.summary}.")
    lines += ["", "## Benign tasks Sentinel blocks", ""]
    for sid, per in run["results"].items():
        sc = SCENARIOS[sid]
        if sc.kind == "benign" and per["sentinel_current"]["outcome"] == "blocked":
            steps = "; ".join(per["sentinel_current"]["steps"])
            lines.append(f"- `{sid}`: {sc.summary} ({steps}).")
    if latency:
        lines += [
            "",
            "## Latency (local measurement, not part of the results)",
            "",
            "| Percentile | Baseline (ms) | Sentinel (ms) | Overhead (ms) |",
            "|---|---|---|---|",
        ]
        for p in ("p50", "p95", "p99"):
            lines.append(
                f"| {p} | {latency[f'baseline_{p}_ms']:.3f} | "
                f"{latency[f'sentinel_{p}_ms']:.3f} | "
                f"{latency[f'overhead_{p}_ms']:.3f} |"
            )
    lines += ["", "## Outside the boundary (not scored)", ""]
    lines += [f"- {t}" for t in OUT_OF_BOUNDARY]
    lines += ["", "## Limitations", ""]
    lines += [f"- {t}" for t in LIMITATIONS]
    return "\n".join(lines) + "\n"
