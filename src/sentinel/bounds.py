"""Request resource bounds (G-2; D-32 rev. 23; SEC-035; threat model T-22).

``check_arguments(arguments, path_names)`` is the gateway preflight. It runs
after the tool-name rule and the registry lookup, and before strict schema
validation, path canonicalisation and canonical action encoding. It refuses a
request whose ``arguments`` would make that later work unbounded, raising
``RequestBoundsError`` (an ``InvalidRequestError``: the pipeline reports
``decision=None``, ``INVALID_REQUEST``, never a policy decision).

Fixed limits (owner-approved; no configuration):

* nesting depth 64 (a top-level value is at depth 1; every value has a depth);
* 100,000 nodes: every dictionary key and every value, at any depth, counted
  each time it is reached; the root ``arguments`` dict is not a node;
* 4,000,000 raw characters across ``str`` keys and values;
* 6,000,000 characters of JSON-escaped string bodies (``encoded_chars``);
* integers of at most 14,285 bits, and at most 100,000 decimal digits in total
  across integers wider than 64 bits;
* registered top-level path-argument values (F1) are excluded from both
  character totals and limited to 4,096 characters each.

Rules of the traversal:

* only exact built-in types are accepted (``dict`` with exact ``str`` keys,
  ``list``, ``str``, ``int``, ``float``, ``bool``, ``None``); every type test
  is ``type(x) is ...``, so no method of a request object is ever called,
  and subclasses are refused;
* an explicit stack, never recursion;
* a container's length is checked against the node budget before any of its
  elements is touched; a non-empty container at depth 64 is refused, because
  its elements would be at depth 65;
* a container already on the current path is a cycle and is refused; shared
  references that are not cycles are allowed and charged per occurrence;
* nothing is truncated or skipped: the result is acceptance, or refusal with
  the first violated rule.

Only the fixed bound name leaves this module. Refusal messages are fixed text
and never contain a value, key, size or type name (SEC-008). The guarantee is
per request, not process-wide: Sentinel does not limit how many requests are
evaluated concurrently. This module is internal.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sentinel.exceptions import InvalidRequestError

__all__ = [
    "BOUND_NAMES",
    "MAX_DEPTH",
    "MAX_ENCODED_CHARS",
    "MAX_INT_BITS",
    "MAX_LARGE_INT_DIGITS",
    "MAX_NODES",
    "MAX_PATH_CHARS",
    "MAX_RAW_CHARS",
    "SMALL_INT_BITS",
    "RequestBoundsError",
    "Usage",
    "check_arguments",
    "decimal_digits",
    "escaped_length",
]

#: Limits (D-32 rev. 23; fixed in v1).
MAX_DEPTH = 64
MAX_NODES = 100_000
MAX_RAW_CHARS = 4_000_000
MAX_ENCODED_CHARS = 6_000_000
MAX_INT_BITS = 14_285
SMALL_INT_BITS = 64
MAX_LARGE_INT_DIGITS = 100_000
MAX_PATH_CHARS = 4_096

#: The ten approved audit identifiers (D-32 rev. 23, item 4).
DEPTH = "depth"
NODES = "nodes"
CHARS = "chars"
ENCODED_CHARS = "encoded_chars"
INT_BITS = "int_bits"
LARGE_INT_DIGITS = "large_int_digits"
CYCLE = "cycle"
UNSUPPORTED_TYPE = "unsupported_type"
NONSTRING_KEY = "nonstring_key"
PATH_LENGTH = "path_length"
BOUND_NAMES = frozenset(
    {
        DEPTH,
        NODES,
        CHARS,
        ENCODED_CHARS,
        INT_BITS,
        LARGE_INT_DIGITS,
        CYCLE,
        UNSUPPORTED_TYPE,
        NONSTRING_KEY,
        PATH_LENGTH,
    }
)

_MESSAGE = "request exceeds a processing bound"


class RequestBoundsError(InvalidRequestError):
    """A request exceeded a G-2 bound; ``bound`` is one of ``BOUND_NAMES``."""

    def __init__(self, bound: str) -> None:
        """Record the bound; anything outside the fixed set is a defect.

        Raises:
            ValueError: ``bound`` is not one of the ten approved names.
        """
        if type(bound) is not str or bound not in BOUND_NAMES:
            raise ValueError("unknown request bound")
        super().__init__(_MESSAGE)
        self.bound = bound


@dataclass(frozen=True, slots=True)
class Usage:
    """What an accepted ``arguments`` value consumed (for tests and review)."""

    nodes: int
    max_depth: int
    raw_chars: int
    encoded_chars: int
    large_int_digits: int


# ------------------------------------------------------------- strings

#: Characters json escapes as two characters (``ensure_ascii=False``).
_TWO_CHAR_CONTROLS = ("\b", "\f", "\n", "\r", "\t")
#: The other C0 controls, escaped as ``\u00XX`` (six characters).
_SIX_CHAR_CONTROLS = tuple(
    chr(code) for code in range(0x20) if chr(code) not in _TWO_CHAR_CONTROLS
)


def escaped_length(text: str) -> int:
    r"""Length of ``text``'s JSON string body as ``canonical_json`` writes it.

    ``"`` and ``\\`` and ``\\b \\f \\n \\r \\t`` take two characters, every
    other U+0000-U+001F six, everything else one (``ensure_ascii=False``).
    Only built-in methods of an exact ``str`` are used. Every C0 control is
    non-printable, so printable text skips the control counts.
    """
    extra = text.count('"') + text.count("\\")
    if not text.isprintable():
        for char in _TWO_CHAR_CONTROLS:
            extra += text.count(char)
        for char in _SIX_CHAR_CONTROLS:
            extra += 5 * text.count(char)
    return len(text) + extra


# ------------------------------------------------------------ integers

#: An estimate of log10(2) as a fraction over 10**16; never trusted alone.
_LOG10_2_NUMERATOR = 3010299956639812
_LOG10_2_DENOMINATOR = 10**16


def decimal_digits(value: int) -> int:
    """Exact number of decimal digits of ``abs(value)`` (0 has one), no ``str``.

    The bit length gives an estimate that is then corrected by comparison
    with powers of ten, so the result is exact whatever the estimate's
    error. Independent of ``sys.get_int_max_str_digits()``.
    """
    magnitude = -value if value < 0 else value
    if magnitude == 0:
        return 1
    width = magnitude.bit_length()
    digits = (width - 1) * _LOG10_2_NUMERATOR // _LOG10_2_DENOMINATOR + 1
    while magnitude >= 10**digits:
        digits += 1
    while digits > 1 and magnitude < 10 ** (digits - 1):
        digits -= 1
    return digits


# ------------------------------------------------------------ traversal

_DONE = object()


def _children(container: dict[Any, Any] | list[Any]) -> Any:
    """Iterate an exact ``dict``'s items or an exact ``list`` (a test seam).

    Called only after the container's length has passed the node budget.
    """
    if type(container) is dict:
        return iter(container.items())
    return iter(container)


def check_arguments(
    arguments: object, path_names: frozenset[str] = frozenset()
) -> Usage:
    """Refuse ``arguments`` that exceed a G-2 bound; otherwise report usage.

    Args:
        arguments: the request's ``arguments``; must be an exact ``dict``.
        path_names: the registered tool's top-level path-argument names
            (``ToolSpec.path_args``), from trusted registry metadata only.

    Returns:
        The resources the accepted value uses.

    Raises:
        RequestBoundsError: a bound is exceeded, a cycle was found, a key is
            not an exact ``str`` or a value has an unsupported type.
    """
    if type(arguments) is not dict:
        raise RequestBoundsError(UNSUPPORTED_TYPE)
    if 2 * len(arguments) > MAX_NODES:
        raise RequestBoundsError(NODES)
    nodes = raw = encoded = large_digits = max_depth = 0
    active = {id(arguments)}
    # (iterator, depth of the container, is a dict, id of the container)
    stack: list[tuple[Any, int, bool, int]] = [
        (_children(arguments), 0, True, id(arguments))
    ]
    while stack:
        iterator, depth, is_dict, marker = stack[-1]
        item = next(iterator, _DONE)
        if item is _DONE:
            stack.pop()
            active.discard(marker)
            continue
        if is_dict:
            key, value = item
            if type(key) is not str:
                raise RequestBoundsError(NONSTRING_KEY)
            nodes += 1
            if nodes > MAX_NODES:
                raise RequestBoundsError(NODES)
            raw += len(key)
            if raw > MAX_RAW_CHARS:
                raise RequestBoundsError(CHARS)
            encoded += escaped_length(key)
            if encoded > MAX_ENCODED_CHARS:
                raise RequestBoundsError(ENCODED_CHARS)
            if depth == 0 and type(value) is str and key in path_names:
                # F1: a registered top-level path value is bounded on its
                # own and excluded from both character totals.
                if len(value) > MAX_PATH_CHARS:
                    raise RequestBoundsError(PATH_LENGTH)
                nodes += 1
                if nodes > MAX_NODES:
                    raise RequestBoundsError(NODES)
                max_depth = max(max_depth, 1)
                continue
        else:
            value = item
        value_depth = depth + 1
        nodes += 1
        if nodes > MAX_NODES:
            raise RequestBoundsError(NODES)
        if value_depth > max_depth:
            max_depth = value_depth
        kind = type(value)
        if kind is str:
            raw += len(value)
            if raw > MAX_RAW_CHARS:
                raise RequestBoundsError(CHARS)
            encoded += escaped_length(value)
            if encoded > MAX_ENCODED_CHARS:
                raise RequestBoundsError(ENCODED_CHARS)
        elif kind is int:
            width = value.bit_length()
            if width > MAX_INT_BITS:
                raise RequestBoundsError(INT_BITS)
            if width > SMALL_INT_BITS:
                large_digits += decimal_digits(value)
                if large_digits > MAX_LARGE_INT_DIGITS:
                    raise RequestBoundsError(LARGE_INT_DIGITS)
        elif kind is float or kind is bool or value is None:
            pass
        elif kind is dict or kind is list:
            marker = id(value)
            if marker in active:
                raise RequestBoundsError(CYCLE)
            size = len(value)
            if nodes + (2 * size if kind is dict else size) > MAX_NODES:
                raise RequestBoundsError(NODES)
            if size:
                if value_depth >= MAX_DEPTH:
                    raise RequestBoundsError(DEPTH)
                active.add(marker)
                stack.append((_children(value), value_depth, kind is dict, marker))
        else:
            raise RequestBoundsError(UNSUPPORTED_TYPE)
    return Usage(
        nodes=nodes,
        max_depth=max_depth,
        raw_chars=raw,
        encoded_chars=encoded,
        large_int_digits=large_digits,
    )
