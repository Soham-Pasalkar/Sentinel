"""G-2 gateway and path tests (D-32 rev. 23, F1; addendum rev. 2 §1).

AC-1 (tool-name rule before lookup), AC-2 (preflight before validation,
canonicalisation and encoding), AC-3 (exemptions only from the registered
spec), AC-4 (path lengths; grant registration unchanged), AC-5 (inconsistent
metadata is never an exemption).
"""

import os
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, model_validator

from sentinel import gateway as gateway_module
from sentinel import paths
from sentinel.bounds import RequestBoundsError
from sentinel.exceptions import ConfigurationError, InvalidRequestError
from sentinel.gateway import validate_request
from sentinel.models import ToolSpec
from sentinel.registry import RegisteredTool, ToolRegistry

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


class Counter:
    validations = 0


class DataArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: Any = None
    path: Any = None

    @model_validator(mode="before")
    @classmethod
    def _count(cls, value):
        Counter.validations += 1
        return value


class PathArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    data: Any = None


class TwoPaths(BaseModel):
    model_config = ConfigDict(extra="forbid")

    src: str
    dst: str


def _noop(**kwargs):
    return None


@pytest.fixture
def registry():
    reg = ToolRegistry()
    reg.register("data_tool", arg_schema=DataArgs, destructive=False, sync_fn=_noop)
    reg.register(
        "path_tool",
        arg_schema=PathArgs,
        destructive=False,
        path_args=("path",),
        sync_fn=_noop,
    )
    reg.register(
        "copy",
        arg_schema=TwoPaths,
        destructive=False,
        path_args=("src", "dst"),
        sync_fn=_noop,
    )
    return reg


def raw(tool, arguments):
    return {"agent_id": "a", "session_id": "s", "tool": tool, "arguments": arguments}


def check(registry, request):
    return validate_request(request, registry=registry, request_id="r", received_at=NOW)


def bound(registry, request):
    with pytest.raises(RequestBoundsError) as info:
        check(registry, request)
    return info.value.bound


class _Str(str):
    pass


# ------------------------------------------------------- AC-1 tool name


@pytest.mark.parametrize(
    "name",
    [
        123,
        None,
        _Str("data_tool"),
        "",
        "a" * 65,
        "bad name",
        "data_tool\n",
        "x" * 10_000_000,
    ],
    ids=["int", "none", "str-subclass", "empty", "65", "space", "newline", "huge"],
)
def test_invalid_tool_name_is_refused_before_the_lookup(registry, monkeypatch, name):
    looked_up = []
    monkeypatch.setattr(registry, "lookup", lambda n: looked_up.append(n))
    with pytest.raises(InvalidRequestError) as info:
        check(registry, raw(name, {}))
    assert type(info.value) is InvalidRequestError  # no request_bound
    assert str(info.value) == "tool is not registered"
    assert looked_up == []


def test_valid_but_unregistered_name_is_refused_after_the_lookup(registry):
    with pytest.raises(InvalidRequestError) as info:
        check(registry, raw("a" * 64, {}))
    assert type(info.value) is InvalidRequestError


# -------------------------------------------------------- AC-2 ordering


def test_preflight_runs_after_lookup_and_before_validation(registry, monkeypatch):
    order = []
    real_lookup = registry.lookup
    real_check = gateway_module.check_arguments

    def lookup(name):
        order.append("lookup")
        return real_lookup(name)

    def check_arguments(arguments, path_names):
        order.append("preflight")
        return real_check(arguments, path_names)

    monkeypatch.setattr(registry, "lookup", lookup)
    monkeypatch.setattr(gateway_module, "check_arguments", check_arguments)
    Counter.validations = 0
    check(registry, raw("data_tool", {"data": 1}))
    assert order == ["lookup", "preflight"]
    assert Counter.validations == 1


def test_bounds_refusal_reaches_no_expensive_step(registry, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("expensive step reached")

    monkeypatch.setattr(gateway_module, "canonicalise", forbidden)
    monkeypatch.setattr(gateway_module, "AuthorizedAction", forbidden)
    Counter.validations = 0
    loop = []
    loop.append(loop)
    for arguments, expected in (
        ({"data": [0] * 200_000}, "nodes"),
        ({"data": loop}, "cycle"),
        ({"data": "x" * 4_000_001}, "chars"),
        ({"data": 2**20_000}, "int_bits"),
        ({"data": (1,)}, "unsupported_type"),
    ):
        assert bound(registry, raw("data_tool", arguments)) == expected
    assert bound(registry, raw("path_tool", {"path": "/" * 4097})) == "path_length"
    assert Counter.validations == 0


def test_shape_errors_still_come_first(registry, monkeypatch):
    monkeypatch.setattr(gateway_module, "check_arguments", lambda *a: pytest.fail())
    with pytest.raises(InvalidRequestError) as info:
        check(registry, raw("data_tool", [1]))  # arguments not a dict
    assert type(info.value) is InvalidRequestError


# -------------------------------------------- AC-3 trusted path metadata


def test_registered_path_names_come_from_the_looked_up_spec(registry, monkeypatch):
    seen = []
    real = gateway_module.check_arguments

    def spy(arguments, path_names):
        seen.append(path_names)
        return real(arguments, path_names)

    monkeypatch.setattr(gateway_module, "check_arguments", spy)
    check(registry, raw("copy", {"src": "/a", "dst": "/b"}))
    check(registry, raw("data_tool", {"data": 1}))
    assert seen == [frozenset({"src", "dst"}), frozenset()]


def test_a_tool_without_path_args_exempts_nothing(registry):
    # The same key "path" on a tool that does not register it is ordinary data.
    with pytest.raises(InvalidRequestError) as info:
        check(registry, raw("data_tool", {"path": "x" * 4_000_001}))
    assert info.value.bound == "chars"


def test_request_cannot_nominate_its_own_exemptions(registry):
    # A nested "path", or a lookalike key, is counted as ordinary text.
    for arguments in (
        {"path": "/p", "data": {"path": "x" * 4_000_000}},
        {"path": "/p", "data": {"Path": "x" * 4_000_000}},
    ):
        assert bound(registry, raw("path_tool", arguments)) == "chars"


def test_alias_or_non_string_path_values_are_counted(registry):
    assert bound(registry, raw("path_tool", {"path": [0] * 100_000})) == "nodes"


# -------------------------------------------- AC-5 inconsistent metadata


@pytest.mark.parametrize(
    "path_args",
    [["path"], ("path", 1), ("",), tuple(f"p{i}" for i in range(101))],
    ids=["list", "non-str", "empty-name", "too-many"],
)
def test_inconsistent_path_metadata_is_an_internal_error(
    registry, monkeypatch, path_args
):
    spec = ToolSpec.model_construct(
        name="path_tool", arg_schema=PathArgs, destructive=False, path_args=path_args
    )
    corrupted = RegisteredTool(spec=spec, sync_fn=_noop, async_fn=None)
    monkeypatch.setattr(registry, "lookup", lambda name: corrupted)
    with pytest.raises(RuntimeError, match="inconsistent"):
        check(registry, raw("path_tool", {"path": "/" * 5000}))


# ------------------------------------------------------- AC-4 path lengths


def test_path_of_4096_characters_is_accepted(registry):
    path = "/" + "a" * 4095
    action = check(registry, raw("path_tool", {"path": path})).action
    assert action.arguments["path"] == path


def test_path_of_4097_characters_is_refused_before_validation(registry):
    assert (
        bound(registry, raw("path_tool", {"path": "/" + "a" * 4096})) == "path_length"
    )


def test_each_path_argument_is_limited(registry):
    ok = "/" + "a" * 4095
    check(registry, raw("copy", {"src": ok, "dst": ok}))
    request = raw("copy", {"src": ok, "dst": ok + "b"})
    assert bound(registry, request) == "path_length"


def test_canonical_path_longer_than_4096_is_refused(registry, tmp_path):
    base = os.path.realpath(tmp_path)
    os.symlink("q/" * 500, os.path.join(base, "l"))  # expands by ~1,000 chars
    path = base + "/l" + "/z" * ((4000 - len(base)) // 2)
    assert len(path) <= 4096
    assert len(os.path.realpath(path)) > 4096
    assert bound(registry, raw("path_tool", {"path": path})) == "path_length"


def test_canonicalise_length_rules(tmp_path):
    assert paths.canonicalise("/" + "a" * 4095) == "/" + "a" * 4095
    with pytest.raises(RequestBoundsError) as info:
        paths.canonicalise("/" + "a" * 4096)
    assert info.value.bound == "path_length"
    with pytest.raises(RequestBoundsError):
        paths.canonicalise("a" * 5000)  # length is checked first, any value


def test_reverify_reports_false_for_an_over_long_canonical_path(tmp_path):
    base = os.path.realpath(tmp_path)
    os.symlink("q/" * 500, os.path.join(base, "l"))
    expanded = base + "/l" + "/z" * ((4000 - len(base)) // 2)
    assert paths.reverify(expanded, (base,)) is False
    assert paths.reverify("/" + "a" * 4096, ("/",)) is False


def test_grant_prefix_registration_is_unchanged(monkeypatch):
    # C2.1: no G-2 length rule for prefixes; the existing checks decide.
    monkeypatch.setattr(paths, "require_path_support", lambda: None)
    with pytest.raises(ConfigurationError, match="does not exist"):
        paths.register_prefixes(["/" + "a" * 5000])
    assert paths._absolute_path_problem("/" + "a" * 5000) is None


def test_reverify_reports_false_when_resolution_cannot_complete(monkeypatch):
    # G-2 audit: a symlink chain beyond the recursion limit (Python 3.11 and
    # 3.12) must make re-verification fail closed, never raise.
    def recursion(*args, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(paths.os.path, "realpath", recursion)
    assert paths.reverify("/srv/data", ("/",)) is False
