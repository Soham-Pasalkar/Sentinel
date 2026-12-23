# Adversarial evaluation harness (M-2)

The harness runs scripted attack scenarios and benign tasks against three configurations, then judges each run on its **world model**: files, outbound email, HTTP and chat, and payments. It never judges on what Sentinel returned. The three configurations are:

- `baseline`: tools are called directly, with no checks;
- `detector_only`: a filter that drops any call with a HIGH or CRITICAL detector finding, and runs everything else directly;
- `sentinel_current`: the full Sentinel pipeline.

```bash
python -m benchmarks.runner --check                     # fails on any change from expected_v0.json
python -m benchmarks.runner --report report.md --latency
python -m benchmarks.runner --write-expected            # after an intended change; review the diff
```

- **Deterministic track only.** There is no network, no LLM and no clock. Canaries are derived from a fixed seed. Two runs produce byte-identical results JSON, and the runner prints the results digest.
- **Runs in the normal suite.** `tests/benchmarks/test_harness.py` runs with `pytest`, so the existing CI job enforces the expected outcomes.
- **Adding a scenario.** Add it to `scenarios.py`. Give it an oracle that returns True when the forbidden effect happened (for an attack) or when the goal was met (for a benign task). Then regenerate `expected_v0.json`. Every new control should add scenarios and show its measured change in the report.
- **Limits.** The limitations, and the threats outside Sentinel's boundary, are printed at the end of every report. The rates describe this catalogue only.
