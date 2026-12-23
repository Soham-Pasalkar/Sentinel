# Output mediation

Every tool result passes through Sentinel's output mediator before anything is released, to the model or to your code. This happens on every path: `SentinelClient.evaluate_request`, the async pipeline, and the LangGraph adapter. A tool is not trusted because it is registered or because the call was allowed.

## What happens to a result

| Result contains | `output_mode="redact"` (default) | `output_mode="block"` |
|---|---|---|
| Plain data with no findings | Released as an equal fresh copy | Same |
| Credentials or personal data: private keys, cloud and API tokens, JWTs, passwords in URLs or assignments, card numbers (including numeric ones), US SSNs | Each span is replaced by `[REDACTED:SENSITIVE_DATA]`; every other character is kept | Withheld |
| Model control tokens (`<\|im_start\|>`, `[INST]`, …) | Replaced by `[REDACTED:PROMPT_INJECTION]` | Withheld |
| Hidden text: Unicode tag characters, bidirectional controls | Removed | Withheld |
| Override or exfiltration instructions ("ignore all previous instructions", "send the password to …") | Withheld | Withheld |
| Any finding inside a dictionary key | Withheld | Withheld |
| A value that is not plain data (`bytes`, custom objects, Pydantic models, `datetime`, sets, generators) | Withheld | Withheld |
| More than `max_output_chars`, `max_output_depth` or `max_output_nodes` | Withheld (never truncated) | Same |

- **Plain data** means `str`, `int`, `float`, `bool`, `None`, `dict` with `str` keys, `list` and `tuple`. Subclasses of `str`, `int` and `float` (for example enums) are released as the base type.
- **When a result is withheld:**
  - the tool did run, and the result reports it truthfully: `decision=allow`, `execution=succeeded`, `output_released=False`, `error_code="OUTPUT_BLOCKED"`;
  - the model sees `output withheld (execution may have occurred)`;
  - the audit records `OUTPUT_WITHHELD` with a fixed cause, such as `prompt_injection`, `limit_chars` or `unsupported_type`;
  - redactions are recorded as counts on `OUTPUT_FILTERED`;
  - no output text is written to the audit, the logs or the result.
- **If the mediator itself fails,** the output is withheld with `OUTPUT_FILTER_FAILED` (D-19).

## Supported output types and the extension boundary

- **Plain data only.** Sentinel inspects and releases exactly these types: `str`, `int`, `float`, `bool`, `None`, `dict` with `str` keys, `list` and `tuple`.
  - Subclasses of `str`, `int` and `float` are converted with the base type's own method (`str.__str__`, `int.__int__`, `float.__float__`), so an overridden `__str__` or `__iter__` is never called.
  - Subclasses of `dict` and `list`, and every other type, are withheld.
- **Framework types.** Only Sentinel's own integrations register handlers for exact framework types. Today that is LangGraph's `ToolMessage` and `Command`. A handler rebuilds a fresh object from inspected values. There is no public registration API and no generic serialisation (`__str__`, `__repr__`, `model_dump`, `__dict__`): Sentinel cannot know what text an arbitrary object becomes when it is shown to the model.
- **Pydantic models, dataclasses, `datetime`, `UUID`, `Decimal`, `bytes`, sets, iterators:** convert them in the tool. For example, return `model.model_dump(mode="json")` or `value.isoformat()`.

## Compatibility (changes from the pass-through filter)

- **New result code `OUTPUT_BLOCKED`.** It comes with `decision=allow` and `execution=succeeded`, with `output_released=False` and `output=None`.
  - Code that treats `decision == ALLOW` as "an output is available" must check `output_released`.
  - Code that lists error codes must accept the new one.
  - The LangGraph adapter shows the existing text `output withheld (execution may have occurred)`.
- **Audit changes:**
  - `OUTPUT_WITHHELD` is now also written for mediation decisions, with `detail={"mediation": "blocked", "cause": ...}`;
  - `OUTPUT_FILTERED` now carries `detail={"mediation": "released" | "redacted", <counts>}`, plus information-flow keys (`labels`, `provenance`) when that is on;
  - `reconstruct()` still reports `output="withheld"` or `"filtered"`.
- **Default mode `redact`.** Released outputs can now differ from what the tool returned: credentials and control tokens become markers, and hidden characters are removed. Tests that compare raw outputs containing such values will see the markers.
- **Unsupported types.** Tools that returned the types above, which were previously passed through, now produce `OUTPUT_BLOCKED` with cause `unsupported_type`.
- **No off switch.** Mediation cannot be disabled through `SentinelClient`. The pass-through filter remains only for `build_pipeline` (internal).

These changes are recorded as pending contract change **E**, with the D-19 mode, in the engineering blueprint.

## Configuration

```python
SentinelConfig(
    output_mode="redact",        # or "block"
    max_output_chars=1_000_000,  # total characters, after NFKC normalisation
    max_output_depth=32,         # nesting depth
    max_output_nodes=100_000,    # values, keys and containers
)
```

There is no setting that turns mediation off.

## How it inspects

- **Normalised view.** Strings and keys are scanned on their NFKC form, with zero-width and other invisible format characters removed. This makes full-width letters, ligatures and zero-width splitting visible to the rules.
- **Instruction view.** Instructions are matched on a stricter view: combining marks are removed and common Cyrillic and Greek lookalike letters are folded to Latin. An override phrase split across strings is also caught, because frameworks show nested data to the model as one text.
- **Redaction.** A changed string keeps every character except the redacted spans and the removed hidden characters. It is then scanned again, and any remaining finding withholds the whole result.

## Limits

- **Heuristic content rules.** They catch known phrasings, control tokens and credential formats. They do not catch:
  - paraphrased, translated or encoded instructions (for example base64), or instructions spread over many separate fields;
  - homoglyphs outside the folded set;
  - secrets with no recognisable format;
  - content inside images or other binary data.
- **Not information-flow control.** Output mediation protects what the model reads. It does not stop data the model has legitimately read from being sent out through a tool it is allowed to use (email, HTTP, chat). That needs session taint and egress rules (planned for M-4).
- **False positives.** Legitimate text that quotes an injection phrase, such as a security article, is withheld.
- **Cost.** In local measurements (macOS arm64, Python 3.11):
  - a typical result (a short string or a small record) takes under 0.1 ms;
  - 100 KB of text takes about 4 ms;
  - 1 MB of text takes 35–80 ms;
  - the worst case within the default bounds (99,000 tiny strings) takes about 200 ms.

  On the async path, this inspection runs on the event loop. Lower the bounds if that matters.
