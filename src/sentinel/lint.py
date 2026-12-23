"""Advisory inspection of tool definitions (M-8; Decision B item 2).

Descriptions, field descriptions, titles and MCP server instructions are
scanned with the same views M-3 uses on tool output (NFKC with invisible
format characters removed; an instruction view with combining marks removed
and Cyrillic/Greek lookalikes folded). Names are compared by an ASCII
skeleton. The results are **advisory**: fixed codes recorded in the
definition snapshot and surfaced through ``SentinelClient.tool_definition``
and the ``DECISION`` audit detail. They never allow or deny a call, and never
refuse a registration (owner decision, 2026-11-19). No text is recorded.

This module is internal.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable
from typing import Any

from sentinel.detector import _INVISIBLE, _PI04
from sentinel.output import _hidden, _instruction, _probe, _spans

__all__ = ["FINDINGS", "inspect_texts", "schema_texts", "skeleton"]

#: The fixed advisory codes.
FINDINGS = frozenset(
    {
        "prompt_injection",
        "control_tokens",
        "hidden_text",
        "sensitive_data",
        "lookalike_name",
    }
)
_MAX_TEXTS = 2_000
_MAX_CHARS = 200_000


def inspect_texts(texts: Iterable[str]) -> set[str]:
    """Advisory codes for the given definition texts (bounded work)."""
    codes: set[str] = set()
    budget = _MAX_CHARS
    for count, raw in enumerate(texts):
        if count >= _MAX_TEXTS or budget <= 0:
            break
        raw = raw[:budget]
        budget -= len(raw)
        text = _INVISIBLE.sub("", unicodedata.normalize("NFKC", raw))
        probe = _probe(text)
        if _hidden(raw):
            codes.add("hidden_text")
        if _instruction(probe):
            codes.add("prompt_injection")
        kinds = {kind for *_, kind in _spans(text)}
        if "control_tokens" in kinds or _PI04.search(probe):
            codes.add("control_tokens")
        if "sensitive_data" in kinds:
            codes.add("sensitive_data")
    return codes


def schema_texts(schema: Any, *, _depth: int = 0) -> list[str]:
    """Every ``description`` and ``title`` string in a JSON schema."""
    found: list[str] = []
    if _depth > 32:
        return found
    if isinstance(schema, dict):
        for key, value in schema.items():
            if key in ("description", "title") and isinstance(value, str):
                found.append(value)
            else:
                found.extend(schema_texts(value, _depth=_depth + 1))
    elif isinstance(schema, list):
        for item in schema:
            found.extend(schema_texts(item, _depth=_depth + 1))
    return found


def skeleton(name: str) -> str:
    """An ASCII lookalike skeleton of a registered name (``[A-Za-z0-9_-]``)."""
    text = name.casefold().replace("_", "").replace("-", "")
    text = text.replace("rn", "m").replace("vv", "w")
    return text.translate(str.maketrans("01i5", "olls"))
