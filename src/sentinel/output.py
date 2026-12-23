"""Output mediation (C-14; FR-015 M3, D-19, SEC-011).

``OutputMediator`` is the proxy's output filter. It inspects every value a
tool returns **before** anything is released, and returns a fresh copy that
contains only inspected data. It never trusts a tool because the tool was
registered or the call was allowed.

What it does, per value:

* **Types.** Only JSON-like data is inspected and released: ``str``, ``int``,
  ``float``, ``bool``, ``None``, ``dict`` with ``str`` keys, ``list`` and
  ``tuple``. Subclasses of ``str``, ``int`` and ``float`` are released as the
  base type. Trusted integrations can register handlers for exact framework
  types (the LangGraph adapter registers ``ToolMessage`` and ``Command``).
  Anything else is withheld (D-19): Sentinel cannot know what text such an
  object becomes when the framework shows it to the model.
* **Bounds.** Total characters, nesting depth and number of values are
  bounded and checked before the expensive work. An output over a bound is
  withheld, never truncated.
* **Content.** Strings and dictionary keys are scanned with the C-13 rules,
  on the NFKC form with invisible format characters removed:

  ==========================================  ===========  ==========
  Finding                                     ``redact``   ``block``
  ==========================================  ===========  ==========
  Credentials and personal data (``SD-*``)    redacted     withheld
  Model control tokens (``PI-04``)            redacted     withheld
  Hidden tag or bidirectional text (``PI-05``)  removed    withheld
  Override or exfiltration instructions       withheld     withheld
  (``PI-01`` to ``PI-03``)
  Any finding in a dictionary key             withheld     withheld
  ==========================================  ===========  ==========

  A redacted span is replaced by a visible marker, so the change is never
  silent; every other character of the string is kept exactly (spans are
  found on a per-character NFKC fold and mapped back to the original). The
  changed string is scanned again; any remaining finding withholds the whole
  output. Instructions are matched on a stricter view (combining marks
  removed, Cyrillic and Greek lookalikes folded), and an override phrase is
  also looked for across strings in rendering order, because frameworks show
  nested data to the model as one text.

Withholding raises ``OutputBlocked`` with a fixed cause; the proxy reports
``OUTPUT_BLOCKED`` with the execution state unchanged (the tool did run).
Any other exception here is a filter failure (D-19: ``OUTPUT_FILTER_FAILED``).
Neither path releases anything, and no output text reaches the audit, logs
or the result: only counts and fixed cause names.

**Limits.** The content rules are heuristics. They catch known phrasings,
token sets and credential formats; they do not catch paraphrased, translated,
encoded (for example base64) or homoglyph-disguised instructions, nor secrets
without a recognisable format. Output mediation protects what the model
reads; it does not track where data goes afterwards (information flow).
"""

from __future__ import annotations

import bisect
import re
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sentinel.detector import (
    _FLAG_SEQUENCE,
    _INVISIBLE,
    _PI04,
    _PI05,
    _SD_PATTERNS,
    _TOKEN,
    _pi01,
    _pi02,
    _sd_accept,
)
from sentinel.exceptions import ConfigurationError

__all__ = [
    "DEFAULT_MAX_OUTPUT_CHARS",
    "DEFAULT_MAX_OUTPUT_DEPTH",
    "DEFAULT_MAX_OUTPUT_NODES",
    "OUTPUT_MODES",
    "REDACTED_CONTROL",
    "REDACTED_SENSITIVE",
    "Mediated",
    "OutputBlocked",
    "OutputMediator",
]

OUTPUT_MODES = ("redact", "block")
DEFAULT_MAX_OUTPUT_CHARS = 1_000_000  # total characters, after NFKC
DEFAULT_MAX_OUTPUT_DEPTH = 32  # nesting depth; a top-level value is 1
DEFAULT_MAX_OUTPUT_NODES = 100_000  # values, keys and containers visited

REDACTED_SENSITIVE = "[REDACTED:SENSITIVE_DATA]"
REDACTED_CONTROL = "[REDACTED:PROMPT_INJECTION]"

#: The fixed causes of ``OutputBlocked`` (recorded in the audit).
CAUSES = frozenset(
    {
        "prompt_injection",
        "sensitive_data",
        "control_tokens",
        "invisible_text",
        "finding_in_key",
        "residual_finding",
        "limit_chars",
        "limit_depth",
        "limit_nodes",
        "cycle",
        "unsupported_type",
        "invalid_structure",
        "session_capacity",  # M-4: the output's labels could not be recorded
    }
)

# PI-04 spans, located in the inspected text itself (the detector matches on
# the casefolded text, whose offsets can differ).
_PI04_TEXT = re.compile(_PI04.pattern, re.IGNORECASE)
# Card numbers released as integers: 13 to 19 digits.
_CARD_MIN, _CARD_MAX = 10**12, 10**19


class OutputBlocked(Exception):  # noqa: N818 - a decision, not an error
    """The output is withheld; ``cause`` is one of ``CAUSES``."""

    def __init__(self, cause: str) -> None:
        """Keep the fixed cause."""
        if cause not in CAUSES:
            cause = "invalid_structure"
        super().__init__(cause)
        self.cause = cause


@dataclass(frozen=True, slots=True)
class Mediated:
    """A released value and its audit detail (counts only)."""

    value: Any
    detail: dict[str, Any] = field(default_factory=dict)


#: Handlers for exact framework types: ``handler(obj, visit) -> new obj``,
#: where ``visit(value)`` mediates a nested value. Registered by trusted
#: integration code only (``_register_output_type``).
_HANDLERS: dict[type, Callable[[Any, Callable[[Any], Any]], Any]] = {}


def _register_output_type(
    cls: type, handler: Callable[[Any, Callable[[Any], Any]], Any]
) -> None:
    """Let ``OutputMediator`` inspect exact instances of ``cls`` (internal)."""
    _HANDLERS[cls] = handler


# Combining marks, removed in the instruction probe only (explicit blocks, so
# the result does not depend on the Unicode version's Mn table).
_MARKS = re.compile(
    "[\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f]"
)
# Cyrillic and Greek letters that render like Latin ones (probe only).
_CONFUSABLES = str.maketrans(
    "\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u0458\u0455\u0501\u04cf"
    "\u0261\u051b\u051d\u04bb\u0410\u0412\u0415\u041a\u041c\u041d\u041e\u0420"
    "\u0421\u0422\u0425\u0406\u0408\u0405\u0423\u0391\u0392\u0395\u0396\u0397"
    "\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7\u03bf\u03b1\u03b9"
    "\u03ba\u03bd\u03c1\u03c4\u03c5\u03c7",
    "aeopcyxijsdlgqwhABEKMHOPCTXIJSYABEZHIKMNOPTYXoaikvptux",
)


def _probe(text: str) -> str:
    """The view instructions are matched on: no marks, homoglyphs folded."""
    if text.isascii():
        return text.casefold()
    decomposed = unicodedata.normalize("NFKD", text)
    return _MARKS.sub("", decomposed).translate(_CONFUSABLES).casefold()


def _instruction(probe: str) -> bool:
    """PI-01, PI-02 (hence PI-03) on the probe view."""
    tokens = _TOKEN.findall(probe)
    return _pi01(tokens) is not None or _pi02(tokens, probe) is not None


# A literal (on the casefolded text) without which a rule cannot match. A
# prefilter only skips work: it never changes a result (tested exhaustively
# against the unfiltered rules).
_DIGITS = re.compile(r"\d")
_PREFILTERS: dict[str, Callable[[str, str], bool]] = {
    "SD-01": lambda t, low: "private key-----" in low,
    "SD-02": lambda t, low: "akia" in low or "asia" in low,
    "SD-03": lambda t, low: "gh" in low and "_" in t,
    "SD-04": lambda t, low: "xox" in low,
    "SD-05": lambda t, low: "k_live_" in low,
    "SD-06": lambda t, low: "eyj" in low,
    "SD-07": lambda t, low: "://" in t and "@" in t,
    "SD-08": lambda t, low: _DIGITS.search(t) is not None,
    "SD-09": lambda t, low: "-" in t and _DIGITS.search(t) is not None,
    "SD-10": lambda t, low: "bearer" in low,
    "SD-11": lambda t, low: any(
        word in low for word in ("password", "passwd", "pwd", "secret", "api")
    ),
}
_PI04_LITERALS = ("<|", "<<sys>>", "[inst]", "[/inst]")


# The only non-ASCII characters ``re.IGNORECASE`` matches to ASCII letters
# (checked over all of Unicode by the tests), folded before the literal check.
_IGNORECASE_ASCII = str.maketrans(
    {"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"}
)


def _spans(text: str, *, prefilter: bool = True) -> list[tuple[int, int, str]]:
    """Credential and control-token spans in ``text``."""
    lowered = text.translate(_IGNORECASE_ASCII).casefold()
    spans: list[tuple[int, int, str]] = []
    for rule_id, pattern in _SD_PATTERNS.items():
        if prefilter and not _PREFILTERS[rule_id](text, lowered):
            continue
        for match in pattern.finditer(text):
            if _sd_accept(rule_id, match):
                end = match.end()
                while end > match.start() and text[end - 1].isspace():
                    end -= 1  # keep the whitespace that follows a secret
                spans.append((match.start(), end, "sensitive_data"))
    if not prefilter or any(token in lowered for token in _PI04_LITERALS):
        for match in _PI04_TEXT.finditer(text):
            spans.append((match.start(), match.end(), "control_tokens"))
    return spans


def _hidden(raw: str) -> list[int]:
    """Raw indexes of PI-05 characters.

    These are tag characters outside emoji flag sequences, and bidirectional
    controls.
    """
    flags = [m.span() for m in _FLAG_SEQUENCE.finditer(raw)]
    return [
        m.start()
        for m in _PI05.finditer(raw)
        if not any(a <= m.start() < b for a, b in flags)
    ]


_NON_ASCII = re.compile(r"[^\x00-\x7f]")


def _fold(raw: str) -> tuple[str, Callable[[int], int]]:
    """Per-character NFKC of ``raw``, without invisible format characters.

    Also returns a function mapping an index in the folded text to the raw
    index it came from, so spans found in the folded text map back to
    ``raw``. ASCII runs are copied as they are; only non-ASCII characters are
    folded one by one.
    """
    if raw.isascii():
        return raw, lambda index: index
    parts: list[str] = []
    starts: list[int] = []  # folded start of each segment
    origins: list[tuple[int, bool]] = []  # (raw start, one-to-one)
    folded_length = 0
    position = 0

    def add(piece: str, raw_start: int, identity: bool) -> None:
        nonlocal folded_length
        if piece:
            parts.append(piece)
            starts.append(folded_length)
            origins.append((raw_start, identity))
            folded_length += len(piece)

    for match in _NON_ASCII.finditer(raw):
        add(raw[position : match.start()], position, True)
        char = match.group(0)
        if not _INVISIBLE.fullmatch(char):
            add(unicodedata.normalize("NFKC", char), match.start(), False)
        position = match.end()
    add(raw[position:], position, True)

    def origin(index: int) -> int:
        segment = bisect.bisect_right(starts, index) - 1
        raw_start, identity = origins[segment]
        return raw_start + (index - starts[segment]) if identity else raw_start

    return "".join(parts), origin


def _redact(raw: str) -> tuple[str, Counter[str]]:
    """``raw`` with secrets and control tokens replaced by markers.

    Hidden characters are removed; every other character is kept exactly.
    """
    folded, origin = _fold(raw)
    ranges: list[list[Any]] = []
    for start, end, kind in sorted(_spans(folded)):
        a, b = origin(start), origin(end - 1) + 1
        if ranges and a < ranges[-1][1]:
            last = ranges[-1]
            last[1] = max(last[1], b)
            if kind == "sensitive_data":
                last[2] = kind
        else:
            ranges.append([a, b, kind])
    hidden = set(_hidden(raw))
    counts: Counter[str] = Counter()
    if hidden:
        counts["invisible_text"] += 1

    def keep(a: int, b: int) -> str:
        if not hidden:
            return raw[a:b]
        return "".join(c for i, c in enumerate(raw[a:b], a) if i not in hidden)

    parts: list[str] = []
    position = 0
    for a, b, kind in ranges:
        parts.append(keep(position, a))
        parts.append(
            REDACTED_SENSITIVE if kind == "sensitive_data" else REDACTED_CONTROL
        )
        counts[kind] += 1
        position = b
    parts.append(keep(position, len(raw)))
    return "".join(parts), counts


class _Walk:
    """One output's inspection: budgets, counts and a fresh copy."""

    def __init__(self, mediator: OutputMediator) -> None:
        self.m = mediator
        self.chars = 0
        self.nodes = 0
        self.counts: Counter[str] = Counter()
        self.active: set[int] = set()
        # Probe views of every string, in rendering order (keys and values,
        # and values only), for instructions split across strings.
        self.probes: list[str] = []
        self.value_probes: list[str] = []

    def count(self, n: int = 1) -> None:
        self.nodes += n
        if self.nodes > self.m.max_nodes:
            raise OutputBlocked("limit_nodes")

    def value(self, value: Any, depth: int) -> Any:
        if depth > self.m.max_depth:
            raise OutputBlocked("limit_depth")
        self.count()
        kind = type(value)
        if kind is str:
            return self.string(value, key=False)
        if value is None or kind is bool:
            return value
        if kind is float:
            return self.number(value)
        if kind is int:
            return self.integer(value)
        if kind is dict or kind is list or kind is tuple:
            return self.container(value, depth)
        handler = _HANDLERS.get(kind)
        if handler is not None:
            return handler(value, lambda item: self.value(item, depth + 1))
        if isinstance(value, str):
            return self.string(str.__str__(value), key=False)
        if isinstance(value, int):
            return self.integer(int.__int__(value))
        if isinstance(value, float):
            return self.number(float.__float__(value))
        raise OutputBlocked("unsupported_type")

    def container(self, value: Any, depth: int) -> Any:
        marker = id(value)
        if marker in self.active:
            raise OutputBlocked("cycle")
        # Preflight: the entries must fit the remaining value budget (len is
        # O(1)), so an oversized container is refused before any work.
        if len(value) > self.m.max_nodes - self.nodes:
            raise OutputBlocked("limit_nodes")
        self.active.add(marker)
        try:
            if type(value) is dict:
                out: dict[str, Any] = {}
                for key, item in list(value.items()):
                    if type(key) is not str:
                        raise OutputBlocked("unsupported_type")
                    self.count()
                    # The key first: the probes follow the rendering order.
                    name = self.string(key, key=True)
                    out[name] = self.value(item, depth + 1)
                return out
            items = [self.value(item, depth + 1) for item in list(value)]
            return items if type(value) is list else tuple(items)
        finally:
            self.active.discard(marker)

    def number(self, value: float) -> Any:
        # A card number can also be released as an integral float.
        if value.is_integer() and _CARD_MIN <= abs(value) < _CARD_MAX:
            checked = self.integer(int(value))
            if checked == REDACTED_SENSITIVE:
                return checked
        return value

    def integer(self, value: int) -> Any:
        if _CARD_MIN <= abs(value) < _CARD_MAX:
            text = str(abs(value))
            match = _SD_PATTERNS["SD-08"].fullmatch(text)
            if match is not None and _sd_accept("SD-08", match):
                if self.m.mode == "block":
                    raise OutputBlocked("sensitive_data")
                self.counts["sensitive_data"] += 1
                return REDACTED_SENSITIVE
        return value

    def string(self, raw: str, *, key: bool) -> str:
        remaining = self.m.max_chars - self.chars
        if len(raw) > remaining:
            raise OutputBlocked("limit_chars")
        ascii_only = raw.isascii()  # NFKC-stable, no invisible or PI-05 characters
        normalised = raw if ascii_only else unicodedata.normalize("NFKC", raw)
        if len(normalised) > remaining:
            raise OutputBlocked("limit_chars")
        self.chars += len(normalised)
        text = normalised if ascii_only else _INVISIBLE.sub("", normalised)
        probe = _probe(text)
        self.probes.append(probe)
        if not key:
            self.value_probes.append(probe)
        if _instruction(probe):
            raise OutputBlocked("prompt_injection")
        spans = _spans(text)
        if _PI04.search(probe) and not any(k == "control_tokens" for *_, k in spans):
            raise OutputBlocked("prompt_injection")  # a token only the probe sees
        hidden = not ascii_only and bool(_hidden(raw))
        if not spans and not hidden:
            return raw
        if key:
            raise OutputBlocked("finding_in_key")
        if self.m.mode == "block":
            kinds = {kind for *_, kind in spans}
            for cause in ("sensitive_data", "control_tokens"):
                if cause in kinds:
                    raise OutputBlocked(cause)
            raise OutputBlocked("invisible_text")
        released, counts = _redact(raw)
        # The released text must be clean on every view, or nothing is released.
        again = _INVISIBLE.sub("", unicodedata.normalize("NFKC", released))
        again_probe = _probe(again)
        if (
            _spans(again)
            or _hidden(released)
            or _instruction(again_probe)
            or _PI04.search(again_probe)
        ):
            raise OutputBlocked("residual_finding")
        self.counts.update(counts)
        return released


class OutputMediator:
    """The C-14 output filter: inspect, then release a fresh copy or withhold.

    Args:
        mode: ``"redact"`` (default, D-19) or ``"block"``.
        max_chars: total characters inspected, after NFKC normalisation.
        max_depth: maximum nesting depth (a top-level value is depth 1).
        max_nodes: maximum number of values, keys and containers.

    Raises:
        ConfigurationError: an unknown mode or a non-positive bound.
    """

    def __init__(
        self,
        mode: str = "redact",
        *,
        max_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
        max_depth: int = DEFAULT_MAX_OUTPUT_DEPTH,
        max_nodes: int = DEFAULT_MAX_OUTPUT_NODES,
    ) -> None:
        """Validate and keep the settings."""
        if mode not in OUTPUT_MODES:
            raise ConfigurationError("output mode must be 'redact' or 'block'")
        for bound in (max_chars, max_depth, max_nodes):
            if type(bound) is not int or bound <= 0:
                raise ConfigurationError("output bounds must be positive integers")
        self.mode = mode
        self.max_chars = max_chars
        self.max_depth = max_depth
        self.max_nodes = max_nodes

    def __call__(self, output: Any) -> Mediated:
        """Return the inspected copy and counts, or raise ``OutputBlocked``."""
        walk = _Walk(self)
        value = walk.value(output, 1)
        # Frameworks render nested data as one text (JSON, or concatenated
        # content blocks): an override phrase split across strings is one
        # phrase to the model (M-3 review R-1). PI-02 is not applied across
        # strings: unrelated fields would combine into false positives.
        for probes in (walk.probes, walk.value_probes):
            if len(probes) > 1 and _pi01(_TOKEN.findall(" ".join(probes))) is not None:
                raise OutputBlocked("prompt_injection")
        detail: dict[str, Any] = {
            "mediation": "redacted" if walk.counts else "released"
        }
        detail.update(sorted(walk.counts.items()))
        return Mediated(value, detail)
