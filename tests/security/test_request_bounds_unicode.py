"""G-2 proof obligations pinned on the running interpreter (D-32 rev. 23).

The 4,000,000 raw and 6,000,000 escaped character limits refuse no request
that the C-13 detector scans completely. The proof rests on three lemmas,
each pinned here against the running Python's ``json`` and Unicode database,
so a future version that breaks one fails loudly (AC-15, AC-22):

1. the serializer escapes ``"`` ``\\`` ``\\b \\f \\n \\r \\t`` to 2 characters,
   other U+0000-U+001F to 6 and everything else to 1, in keys and values;
2. escapable characters are NFKC-invariant, have combining class 0 and occur
   in no canonical decomposition, so NFKC never merges them;
3. no character's full canonical decomposition is longer than 4.

Also: the traversal's node and depth units equal the detector's (AC-10), and
seeded near-limit requests the detector accepts pass the preflight.
"""

import random
import unicodedata
from datetime import UTC, datetime
from typing import Any

import pytest

from sentinel import detector as det
from sentinel.action import canonical_json
from sentinel.bounds import check_arguments, escaped_length
from sentinel.exceptions import InvalidRequestError
from sentinel.models import SecurityContext, SecurityRequest

ESCAPABLE = {chr(c) for c in range(0x20)} | {'"', "\\"}
CODE_POINTS = [chr(c) for c in range(0x110000) if not 0xD800 <= c <= 0xDFFF]


@pytest.fixture(autouse=True)
def _unicode_version(record_property):
    record_property("unicode", unicodedata.unidata_version)


# ------------------------------------------------------- lemma 1: serializer


def test_escaped_length_equals_canonical_json_for_every_value_character():
    wrong = [
        ch for ch in CODE_POINTS if escaped_length(ch) != len(canonical_json(ch)) - 2
    ]
    assert wrong == []


def test_escaped_length_equals_canonical_json_for_every_key_character():
    wrong = [
        ch
        for ch in CODE_POINTS
        if escaped_length(ch) != len(canonical_json({ch: 0})) - 6
    ]
    assert wrong == []


def test_escaped_length_is_additive_over_a_mixed_string():
    text = "".join(CODE_POINTS[::97]) + "".join(sorted(ESCAPABLE))
    assert escaped_length(text) == len(canonical_json(text)) - 2


def test_lone_surrogates_are_refused_by_the_serializer():
    for code in range(0xD800, 0xE000):
        with pytest.raises(InvalidRequestError):
            canonical_json(chr(code))


# ---------------------------------------------------- lemmas 2 and 3: NFKC


def test_escapable_characters_are_nfkc_invariant_and_not_combining():
    for ch in ESCAPABLE:
        assert unicodedata.normalize("NFKC", ch) == ch
        assert unicodedata.combining(ch) == 0


def test_no_canonical_decomposition_contains_an_escapable_character():
    found = [
        f"U+{ord(ch):04X}"
        for ch in CODE_POINTS
        if ch not in ESCAPABLE and ESCAPABLE & set(unicodedata.normalize("NFD", ch))
    ]
    assert found == []


def test_no_canonical_decomposition_is_longer_than_four():
    assert max(len(unicodedata.normalize("NFD", ch)) for ch in CODE_POINTS) <= 4


def test_escapables_never_merge_with_combining_marks_or_jamo():
    marks = [
        ch
        for ch in CODE_POINTS
        if unicodedata.combining(ch) or 0x1160 <= ord(ch) <= 0x11FF
    ]
    merged = [
        (e, m)
        for e in ESCAPABLE
        for m in marks
        for text in (e + m, m + e)
        if len(unicodedata.normalize("NFKC", text)) < 2
    ]
    assert merged == []


# ------------------------------------------- inclusion: detector-accepted


NOW = datetime(2026, 11, 19, tzinfo=UTC)
#: (raw text, NFKC characters): escape-heavy, contracting, expanding, other.
UNITS = [
    ("\x01", 1),
    ('"', 1),
    ("\\", 1),
    ("\n", 1),
    ("ᾏ", 1),  # 4:1 contraction
    ("각", 1),  # Hangul jamo, 3:1
    ("é", 1),
    ("ﷺ", 18),  # NFKC expansion
    ("\U0001f600", 1),
    ("＂", 1),  # fullwidth quote: NFKC gives '"'
    ("​", 1),
    ("a", 1),
]


def _detector_completes(arguments: dict[str, Any]) -> bool:
    request = SecurityRequest(
        request_id="r",
        received_at=NOW,
        agent_id="a",
        session_id="s",
        tool="t",
        arguments=arguments,
    )
    findings = det.HeuristicDetector().analyze(
        request, SecurityContext(agent_id="a", authorized=False)
    )
    return all(f.code != det.SCAN_INCOMPLETE for f in findings)


def _near_limit_request(seed: int) -> dict[str, Any]:
    rng = random.Random(seed)  # noqa: S311 - a seeded test corpus
    weights = [rng.random() for _ in UNITS]
    units, remaining, parts = 0, 990_000, {}
    while remaining > 0:
        size = min(remaining, rng.randint(5_000, 40_000))
        chosen, used = [], 0
        while used < size:
            text, cost = rng.choices(UNITS, weights)[0]
            chosen.append(text)
            used += cost
        units += used
        remaining -= used
        key = f"k{len(parts)}"
        parts[key] = "".join(chosen) if rng.random() < 0.7 else {"n": ["".join(chosen)]}
    return parts


@pytest.mark.parametrize("seed", range(6))
def test_near_limit_requests_the_detector_accepts_pass_the_preflight(seed):
    arguments = _near_limit_request(seed)
    if not _detector_completes(arguments):
        pytest.skip("generator produced a request the detector does not accept")
    usage = check_arguments(arguments)
    assert usage.raw_chars <= 4_000_000 and usage.encoded_chars <= 6_000_000


def test_the_escape_heaviest_detector_accepted_request_fits():
    arguments = {"k": "\x01" * 999_999}  # 1,000,000 NFKC characters
    assert _detector_completes(arguments)
    assert check_arguments(arguments).encoded_chars == 1 + 6 * 999_999


# -------------------------------- AC-10: traversal units equal the detector


def _detector_count(arguments):
    scan = det._Scan()
    try:
        for name in scan.ordered_keys(arguments, "arguments"):
            scan.values += 1
            scan.scan_string(name, "k")
            scan.visit(arguments[name], 1, "v")
    except det._Incomplete as stop:
        return stop.limit, scan.values
    return None, scan.values


def _random_value(rng, depth):
    roll = rng.random()
    if depth > 40 or roll < 0.4:
        return rng.choice([1, "s", None, 2.5, True, ""])
    if roll < 0.7:
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {f"k{i}": _random_value(rng, depth + 1) for i in range(rng.randint(0, 3))}


def test_node_count_and_depth_verdict_equal_the_detector():
    rng = random.Random(20261119)  # noqa: S311 - a seeded test corpus
    compared = 0
    for _ in range(20_000):
        arguments = {f"a{i}": _random_value(rng, 1) for i in range(rng.randint(0, 3))}
        usage = check_arguments(arguments)  # every generated value is in bounds
        limit, values = _detector_count(arguments)
        assert (usage.max_depth > det.MAX_SCAN_DEPTH) == (limit == "depth")
        if limit is None:
            assert usage.nodes == values
            compared += 1
    assert compared > 15_000
