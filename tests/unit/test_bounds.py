"""G-2 preflight unit tests (D-32 rev. 23; addendum rev. 2 §2-§3; SEC-035).

AC-6 to AC-8 (integers), AC-10 to AC-15 (traversal, characters), AC-19
(identifier validation). Every limit is tested at the boundary and one past
it, and every refusal names exactly one of the ten approved identifiers.
"""

import enum
import sys
import time
from decimal import Decimal

import pytest

from sentinel import bounds
from sentinel.bounds import (
    BOUND_NAMES,
    MAX_DEPTH,
    MAX_ENCODED_CHARS,
    MAX_INT_BITS,
    MAX_LARGE_INT_DIGITS,
    MAX_NODES,
    MAX_PATH_CHARS,
    MAX_RAW_CHARS,
    SMALL_INT_BITS,
    RequestBoundsError,
    Usage,
    check_arguments,
    decimal_digits,
    escaped_length,
)
from sentinel.exceptions import InvalidRequestError

APPROVED = {
    "depth",
    "nodes",
    "chars",
    "encoded_chars",
    "int_bits",
    "large_int_digits",
    "cycle",
    "unsupported_type",
    "nonstring_key",
    "path_length",
}
CANARY = "CANARY-g2-7f31"


def bound_of(arguments, path_names=frozenset()):
    with pytest.raises(RequestBoundsError) as info:
        check_arguments(arguments, path_names)
    return info.value.bound


def nest(levels, leaf=0):
    value = leaf
    for _ in range(levels):
        value = [value]
    return value


# ------------------------------------------------------------- contract


def test_sec035_limits_are_the_approved_values():
    assert (MAX_DEPTH, MAX_NODES, MAX_RAW_CHARS, MAX_ENCODED_CHARS) == (
        64,
        100_000,
        4_000_000,
        6_000_000,
    )
    assert (MAX_INT_BITS, SMALL_INT_BITS, MAX_LARGE_INT_DIGITS, MAX_PATH_CHARS) == (
        14_285,
        64,
        100_000,
        4_096,
    )


def test_sec035_identifiers_are_exactly_the_ten_approved():
    assert BOUND_NAMES == APPROVED
    assert type(BOUND_NAMES) is frozenset


@pytest.mark.parametrize("name", sorted(APPROVED))
def test_bounds_error_accepts_each_approved_name(name):
    error = RequestBoundsError(name)
    assert error.bound == name
    assert isinstance(error, InvalidRequestError)
    assert str(error) == "request exceeds a processing bound"


class _Str(str):
    pass


@pytest.mark.parametrize(
    "bad", ["", "Nodes", "raw_chars", "invalid_shape", None, 1, _Str("nodes")]
)
def test_bounds_error_refuses_any_other_name(bad):
    # AC-19: an identifier outside the fixed set is a programming error.
    with pytest.raises(ValueError, match="unknown request bound"):
        RequestBoundsError(bad)


def test_bounds_module_is_internal():
    import sentinel

    assert "RequestBoundsError" not in sentinel.__all__
    assert "check_arguments" not in sentinel.__all__


# ----------------------------------------------------- traversal examples


@pytest.mark.parametrize(
    ("arguments", "usage"),
    [
        ({}, Usage(0, 0, 0, 0, 0)),
        ({"a": 1}, Usage(2, 1, 1, 1, 0)),
        ({"a": [1, 2]}, Usage(4, 2, 1, 1, 0)),
        ({"a": {"b": "x\n"}}, Usage(4, 2, 4, 5, 0)),
        ({"a": True, "b": 2**64}, Usage(4, 1, 2, 2, 20)),
        ({"a": None, "b": 1.5, "c": []}, Usage(6, 1, 3, 3, 0)),
        ({"cfg": {"path": "/x" * 3000}}, Usage(4, 2, 6007, 6007, 0)),
    ],
)
def test_addendum_traversal_examples(arguments, usage):
    assert check_arguments(arguments) == usage


def test_shared_reference_is_charged_per_occurrence():
    shared = [1]
    assert check_arguments({"a": shared, "b": shared}) == Usage(6, 2, 2, 2, 0)


def test_registered_path_value_is_exempt_from_character_totals():
    usage = check_arguments({"path": "/srv/x", "n": 5}, frozenset({"path"}))
    assert usage == Usage(4, 1, 5, 5, 0)  # key "path" counts, its value does not


# ----------------------------------------------------------------- depth


def test_value_at_depth_64_is_accepted():
    # 63 lists, the scalar inside the innermost is at depth 64.
    assert check_arguments({"a": nest(63)}).max_depth == MAX_DEPTH


def test_empty_container_at_depth_64_is_accepted():
    assert check_arguments({"a": nest(63, [])}).max_depth == MAX_DEPTH


@pytest.mark.parametrize("leaf", [0, [], {}])
def test_non_empty_container_at_depth_64_is_refused(leaf):
    container = [leaf] if leaf != {} else {"k": 0}
    assert bound_of({"a": nest(63, container)}) == "depth"


def test_dict_depth_is_counted_like_list_depth():
    value = 0
    for _ in range(64):
        value = {"k": value}
    assert bound_of({"a": value}) == "depth"
    value = 0
    for _ in range(63):
        value = {"k": value}
    assert check_arguments({"a": value}).max_depth == 64


def test_very_deep_nesting_is_refused_without_recursion():
    started = time.perf_counter()
    assert bound_of({"a": nest(100_000)}) == "depth"
    assert time.perf_counter() - started < 1.0


# ----------------------------------------------------------------- nodes


def test_exactly_the_node_limit_is_accepted_for_a_list():
    # key + list + 99,998 elements = 100,000
    assert check_arguments({"a": [0] * 99_998}).nodes == MAX_NODES


def test_one_node_over_the_limit_is_refused_for_a_list():
    assert bound_of({"a": [0] * 99_999}) == "nodes"


def test_exactly_the_node_limit_is_accepted_for_a_nested_dict():
    inner = {f"k{i}": 0 for i in range(49_999)}  # 1 + 1 + 2 * 49,999
    assert check_arguments({"a": inner}).nodes == MAX_NODES


def test_one_node_over_the_limit_is_refused_for_a_nested_dict():
    assert bound_of({"a": {f"k{i}": 0 for i in range(50_000)}}) == "nodes"


def test_root_dict_is_charged_before_iteration():
    assert check_arguments({f"k{i}": 0 for i in range(50_000)}).nodes == MAX_NODES
    assert bound_of({f"k{i}": 0 for i in range(50_001)}) == "nodes"


def test_oversized_root_is_refused_before_it_is_iterated(monkeypatch):
    seen = []
    monkeypatch.setattr(bounds, "_children", lambda c: seen.append(c) or iter(()))
    assert bound_of({f"k{i}": 0 for i in range(50_001)}) == "nodes"
    assert seen == []


def test_a_sibling_key_after_a_full_container_is_counted():
    # The list's own charge fits (2 + 99,998); the next key is node 100,001.
    assert bound_of({"a": [0] * 99_998, "b": 1}) == "nodes"


def test_a_sibling_value_after_a_full_container_is_counted():
    # 2 + 99,997 = 99,999; key "b" is 100,000; its value is 100,001.
    assert bound_of({"a": [0] * 99_997, "b": 1}) == "nodes"
    assert check_arguments({"a": [0] * 99_996, "b": 1}).nodes == MAX_NODES


def test_an_exempt_path_value_still_counts_as_a_node():
    names = frozenset({"path"})
    assert bound_of({"a": [0] * 99_997, "path": "/p"}, names) == "nodes"
    assert check_arguments({"a": [0] * 99_996, "path": "/p"}, names).nodes == MAX_NODES


def test_nested_siblings_are_counted_exactly_once():
    arguments = {"a": [[0] * 3, {"k": [1, 2]}], "b": {"c": "x"}}
    # a, list, [3 ints] = 1+1+1+3, dict + k + list + 2 ints = 5; b, dict, c, "x" = 4
    assert check_arguments(arguments).nodes == 2 + (1 + 3) + 5 + 4


def test_oversized_key_alone_is_refused():
    assert bound_of({"k" * (MAX_RAW_CHARS + 1): 1}) == "chars"
    assert bound_of({"\x01" * 1_000_001: 1}) == "encoded_chars"


def test_oversized_container_is_refused_before_any_element_is_touched(monkeypatch):
    seen = []
    real = bounds._children

    def spy(container):
        seen.append(len(container))
        return real(container)

    monkeypatch.setattr(bounds, "_children", spy)
    assert bound_of({"a": [0] * 10_000_000}) == "nodes"
    assert seen == [1]  # only the root was ever iterated


def test_shared_dag_is_refused_by_its_logical_size():
    value = 1
    for _ in range(9):
        value = [value] * 10  # 10**9 leaves from 9 small lists
    started = time.perf_counter()
    assert bound_of({"a": value}) == "nodes"
    assert time.perf_counter() - started < 2.0


# ----------------------------------------------------------------- cycles


def test_self_cycle_is_refused():
    loop = []
    loop.append(loop)
    assert bound_of({"a": loop}) == "cycle"


def test_two_node_cycle_is_refused():
    first, second = [], []
    first.append(second)
    second.append(first)
    assert bound_of({"a": first}) == "cycle"


def test_cycle_through_a_dict_value_is_refused():
    node = {}
    node["self"] = node
    assert bound_of({"a": node}) == "cycle"


def test_reference_back_to_the_root_is_a_cycle():
    root = {}
    root["a"] = [root]
    assert bound_of(root) == "cycle"


def test_siblings_sharing_a_container_are_not_a_cycle():
    shared = {"k": [1]}
    # key + list, then per occurrence: dict, its key, the inner list, the int
    assert check_arguments({"a": [shared, shared]}).nodes == 2 + 2 * 4


# ---------------------------------------------------------------- types


class Recorder:
    """Every dunder records its call; nothing may be called by the preflight."""

    calls: list = []

    def _record(self, name):
        Recorder.calls.append(name)

    def __len__(self):
        self._record("__len__")
        return 0

    def __iter__(self):
        self._record("__iter__")
        return iter(())

    def __eq__(self, other):
        self._record("__eq__")
        return False

    def __hash__(self):
        self._record("__hash__")
        return 0

    def __repr__(self):
        self._record("__repr__")
        return "R"

    def __index__(self):
        self._record("__index__")
        return 0

    def __bool__(self):
        self._record("__bool__")
        return True


def _subclass(base):
    def record(name):
        def method(self, *args, **kwargs):
            Recorder.calls.append(name)
            return getattr(base, name)(self, *args, **kwargs)

        return method

    names = ["__len__", "__iter__", "__eq__", "__hash__", "__repr__"]
    names += ["count", "isprintable", "bit_length", "items"]
    return type(
        f"Hostile{base.__name__}",
        (base,),
        {n: record(n) for n in names if hasattr(base, n)},
    )


class Color(enum.IntEnum):
    RED = 1


@pytest.mark.parametrize(
    "value",
    [
        (1, 2),
        b"bytes",
        bytearray(b"x"),
        {1, 2},
        frozenset({1}),
        Decimal("1.5"),
        1 + 2j,
        Color.RED,
        object(),
        Recorder(),
        _subclass(dict)(a=1),
        _subclass(list)([1]),
        _subclass(str)("text"),
        _subclass(int)(7),
        _subclass(float)(1.5),
    ],
    ids=lambda v: type(v).__name__,
)
def test_unsupported_types_are_refused_without_calling_them(value):
    Recorder.calls = []
    assert bound_of({"a": value}) == "unsupported_type"
    assert Recorder.calls == []


def test_unsupported_type_nested_deep_is_refused():
    assert bound_of({"a": [{"b": [(1,)]}]}) == "unsupported_type"


@pytest.mark.parametrize("key", [1, None, (1,), 1.5, True])
def test_non_string_keys_are_refused(key):
    assert bound_of({"a": {key: 1}}) == "nonstring_key"
    assert bound_of({key: 1}) == "nonstring_key"


def test_string_subclass_key_is_refused_without_calling_it():
    key = _subclass(str)("k")
    arguments = {"a": {key: 1}}
    Recorder.calls = []
    assert bound_of(arguments) == "nonstring_key"
    assert Recorder.calls == []


def test_root_must_be_an_exact_dict():
    assert bound_of([1]) == "unsupported_type"
    assert bound_of(_subclass(dict)()) == "unsupported_type"


def test_bool_is_not_an_integer():
    assert check_arguments({"a": True, "b": False}).large_int_digits == 0


# ------------------------------------------------------------ characters


def test_exactly_the_raw_character_limit_is_accepted():
    usage = check_arguments({"a": "x" * (MAX_RAW_CHARS - 1)})
    assert usage.raw_chars == MAX_RAW_CHARS


def test_one_raw_character_over_is_refused():
    assert bound_of({"a": "x" * MAX_RAW_CHARS}) == "chars"


def test_raw_characters_aggregate_over_keys_and_nested_values():
    half = MAX_RAW_CHARS // 2
    assert bound_of({"k" * half: ["v" * (half + 1)]}) == "chars"
    assert check_arguments({"k" * half: ["v" * half]}).raw_chars == MAX_RAW_CHARS


def test_exactly_the_encoded_character_limit_is_accepted():
    # key 1 + 999,999 controls x 6 + 5 = 6,000,000
    usage = check_arguments({"a": "\x01" * 999_999 + "x" * 5})
    assert usage.encoded_chars == MAX_ENCODED_CHARS


def test_one_encoded_character_over_is_refused():
    assert bound_of({"a": "\x01" * 999_999 + "x" * 6}) == "encoded_chars"


def test_encoded_count_includes_keys():
    assert bound_of({"\x01" * 600_000: "\x01" * 400_001}) == "encoded_chars"


def test_raw_limit_is_checked_before_the_escape_scan(monkeypatch):
    calls = []
    monkeypatch.setattr(
        bounds, "escaped_length", lambda text: calls.append(len(text)) or len(text)
    )
    assert bound_of({"a": "x" * MAX_RAW_CHARS}) == "chars"
    assert calls == [1]  # the key was scanned; the oversized value never was


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", 0),
        ("abc", 3),
        ('"', 2),
        ("\\", 2),
        ("\b\f\n\r\t", 10),
        ("\x00", 6),
        ("\x1f", 6),
        ("\x7f", 1),
        ("  ", 2),
        ("é😀", 2),
        ('a"b\\c\x01', 13),
    ],
)
def test_escaped_length_examples(text, expected):
    assert escaped_length(text) == expected


# ----------------------------------------------------- registered paths


def test_path_value_up_to_4096_characters_is_accepted_and_exempt():
    usage = check_arguments({"path": "/" + "a" * 4095}, frozenset({"path"}))
    assert usage.raw_chars == 4  # only the key


def test_path_value_over_4096_characters_is_refused():
    assert bound_of({"path": "/" + "a" * 4096}, frozenset({"path"})) == "path_length"


def test_each_registered_path_is_bounded_independently():
    names = frozenset({"src", "dst"})
    usage = check_arguments({"src": "/" * 4096, "dst": "/" * 4096}, names)
    assert usage.raw_chars == 6
    assert bound_of({"src": "/" * 4096, "dst": "/" * 4097}, names) == "path_length"


def test_exemption_lets_a_full_budget_coexist_with_a_long_path():
    # The F1 counterexample shape: a detector-sized payload plus a long raw
    # path is accepted, because the raw path is bounded on its own.
    arguments = {"path": "/x/.." * 819, "data": "\x01" * 999_990}
    usage = check_arguments(arguments, frozenset({"path"}))
    assert usage.encoded_chars == 8 + 6 * 999_990


@pytest.mark.parametrize(
    "arguments",
    [
        {"cfg": {"path": "/" + "a" * 4096}},  # nested, same name
        {"Path": "/" + "a" * 4096},  # similar name
        {"path ": "/" + "a" * 4096},
        {"path​": "/" + "a" * 4096},
        {"other": "/" + "a" * 4096},  # not registered
    ],
)
def test_only_the_exact_registered_top_level_key_is_exempt(arguments):
    usage = check_arguments(arguments, frozenset({"path"}))
    assert usage.raw_chars >= 4097  # counted as ordinary text, no path_length


def test_non_string_path_value_is_counted_not_exempt():
    assert bound_of({"path": [0] * 100_000}, frozenset({"path"})) == "nodes"
    usage = check_arguments({"path": ["x" * 5000]}, frozenset({"path"}))
    assert usage.raw_chars == 5004


def test_without_registered_paths_nothing_is_exempt():
    assert check_arguments({"path": "/" + "a" * 5000}).raw_chars == 5005


# --------------------------------------------------------------- integers


@pytest.mark.parametrize("sign", [1, -1])
def test_integer_width_boundary(sign):
    assert check_arguments({"a": sign * (2**MAX_INT_BITS - 1)})
    assert bound_of({"a": sign * 2**MAX_INT_BITS}) == "int_bits"


@pytest.mark.parametrize(
    ("value", "digits"),
    [
        (0, 0),
        (2**64 - 1, 0),
        (-(2**64 - 1), 0),
        (-(2**63), 0),
        (2**64, 20),
        (-(2**64), 20),
        (10**20, 21),
        (10**20 - 1, 20),
    ],
)
def test_only_integers_wider_than_64_bits_count_digits(value, digits):
    assert check_arguments({"a": value}).large_int_digits == digits


def test_large_digit_budget_boundary():
    # 2**64 has 20 digits: 5,000 of them are exactly 100,000.
    assert check_arguments({"a": [2**64] * 5_000}).large_int_digits == 100_000
    assert bound_of({"a": [2**64] * 5_001}) == "large_int_digits"


def test_repeated_integer_object_is_counted_per_occurrence():
    big = 2**64
    assert check_arguments({"a": big, "b": big}).large_int_digits == 40


def test_int_width_is_checked_before_digit_counting(monkeypatch):
    monkeypatch.setattr(bounds, "decimal_digits", lambda value: pytest.fail("ran"))
    assert bound_of({"a": 2**20_000}) == "int_bits"


def _str_digits(value):
    old = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)
    try:
        return len(str(abs(value)))
    finally:
        sys.set_int_max_str_digits(old)


def test_decimal_digits_at_13301_bits():
    # A fixed log10(2) constant (30103 / 100000) is wrong at this width.
    for value in (2**13300, 2**13301 - 1, -(2**13300), 10**4003, 10**4003 - 1):
        assert decimal_digits(value) == _str_digits(value)


def test_decimal_digits_on_every_bit_length_edge():
    for width in range(1, MAX_INT_BITS + 1, 7):
        for value in (1 << (width - 1), (1 << width) - 1):
            assert decimal_digits(value) == _str_digits(value)
            assert decimal_digits(-value) == _str_digits(value)


def test_decimal_digits_on_every_power_of_ten_edge():
    for k in range(1, 4_301):
        for value in (10**k - 1, 10**k, 10**k + 1):
            if value.bit_length() <= MAX_INT_BITS:
                assert decimal_digits(value) == _str_digits(value)


@pytest.mark.parametrize("numerator", [0, 2_500_000_000_000_000, 4_000_000_000_000_000])
def test_decimal_digits_is_exact_whatever_the_estimate(monkeypatch, numerator):
    # The log10(2) estimate is only a starting point: corrected both ways.
    monkeypatch.setattr(bounds, "_LOG10_2_NUMERATOR", numerator)
    for value in (2**64, 10**19, 10**20 - 1, 2**13300, 2**14284 - 1, -(10**4000)):
        assert decimal_digits(value) == _str_digits(value)


def test_decimal_digits_of_zero_and_small_values():
    assert [decimal_digits(v) for v in (0, 1, -1, 9, 10, -99, 100)] == [
        1,
        1,
        1,
        1,
        2,
        2,
        3,
    ]


@pytest.mark.parametrize("limit", [0, 640, 4300])
def test_preflight_is_independent_of_int_max_str_digits(limit):
    old = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(limit)
    try:
        usage = check_arguments({"a": [2**14_284 - 1, 2**3000, -(2**65)]})
    finally:
        sys.set_int_max_str_digits(old)
    assert usage.large_int_digits == 4300 + 904 + 20


def test_large_integer_accounting_is_fast_at_the_budget():
    values = [2**14_284 - 1] * 23  # 98,900 digits
    started = time.perf_counter()
    assert check_arguments({"a": values}).large_int_digits == 98_900
    assert time.perf_counter() - started < 1.0


# ------------------------------------------------- order, purity, messages


def test_first_violated_rule_follows_insertion_order():
    loop = []
    loop.append(loop)
    assert bound_of({"a": loop, "b": (1,)}) == "cycle"
    assert bound_of({"b": (1,), "a": loop}) == "unsupported_type"


def test_outcome_does_not_depend_on_insertion_order():
    items = [("a", [0] * 60_000), ("b", [0] * 40_000)]
    assert bound_of(dict(items)) == "nodes"
    assert bound_of(dict(reversed(items))) == "nodes"


def test_cycle_is_reported_before_the_node_budget():
    loop = [0] * 10
    loop.append(loop)
    assert bound_of({"a": loop}) == "cycle"


def test_arguments_are_not_mutated():
    nested = {"b": [1, "x", {"c": None}]}
    arguments = {"a": nested, "path": "/p"}
    before = repr(arguments)
    check_arguments(arguments, frozenset({"path"}))
    assert repr(arguments) == before
    assert arguments["a"] is nested


def test_refusal_messages_never_contain_request_content():
    loop = []
    loop.append(loop)
    for arguments in (
        {CANARY: loop},
        {"a": {CANARY: (CANARY,)}},
        {"a": CANARY * 1_000_000},
        {CANARY: 2**20_000},
    ):
        with pytest.raises(RequestBoundsError) as info:
            check_arguments(arguments)
        assert CANARY not in str(info.value)
        assert CANARY not in repr(info.value.args)


# ------------------------------------- concurrent mutation (G-2 audit)


def test_list_growing_during_the_walk_is_still_bounded(monkeypatch):
    # Another application thread appending while the preflight iterates:
    # the per-item node count, not the up-front length check, stops it.
    real = bounds._children

    def growing(container):
        if type(container) is list:

            def generate():
                index = 0
                while index < len(container):
                    container.append(0)  # grows by one for every item read
                    yield container[index]
                    index += 1

            return generate()
        return real(container)

    monkeypatch.setattr(bounds, "_children", growing)
    started = time.perf_counter()
    assert bound_of({"a": [0] * 10}) == "nodes"
    assert time.perf_counter() - started < 2.0


def test_dict_resized_during_the_walk_raises_and_is_not_skipped(monkeypatch):
    # A dict changed by another thread mid-walk raises (RuntimeError); the
    # pipeline reports it as INTERNAL_ERROR. It is never silently skipped.
    data = {f"k{i}": 0 for i in range(10)}
    real = bounds._children

    def resizing(container):
        iterator = real(container)
        if container is data:
            first = next(iterator)
            data["added"] = 1  # the dict changes size mid-iteration
            return iter([first, *iterator])
        return iterator

    monkeypatch.setattr(bounds, "_children", resizing)
    with pytest.raises(RuntimeError):
        check_arguments({"a": data})
