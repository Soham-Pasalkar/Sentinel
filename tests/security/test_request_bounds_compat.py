"""G-2 compatibility through the public client (D-32 rev. 23 guarantee; AC-15).

Uses only ``SentinelClient``, so it also runs against pre-G-2 code:

* requests the C-13 detector scans completely keep their outcome, including
  the two F1 counterexamples (a long raw path that canonicalises short);
* between the detector's limits and the G-2 ceilings, SC-01 still decides
  (DENY ``SCAN_INCOMPLETE``); beyond a ceiling the request is
  ``INVALID_REQUEST`` (an operational refusal);
* refusals that were already ``INVALID_REQUEST`` stay ``INVALID_REQUEST``.
"""

import os
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import Decision, SentinelClient, SentinelConfig
from sentinel.models import ToolGrant
from sentinel.policy import SecurityPolicy


class DataArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: Any = None


class PathData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    data: Any = None


@pytest.fixture
def client(tmp_path):
    base = os.path.realpath(tmp_path)
    c = SentinelClient(
        SecurityPolicy(version="g2-compat"),
        SentinelConfig(audit_db_path=os.path.join(base, "audit.db")),
    )
    c.register_tool("data_tool", arg_schema=DataArgs, destructive=False, sync_fn=_ok)
    c.register_tool(
        "pdata",
        arg_schema=PathData,
        destructive=False,
        path_args=("path",),
        sync_fn=_ok,
    )
    c.register_agent(
        "agent",
        credential=SecretStr("token"),
        grants=[
            ToolGrant(tool="data_tool"),
            ToolGrant(tool="pdata", allowed_path_prefixes=(base,)),
        ],
    )
    c.base = base
    yield c
    c.close()


def _ok(**kwargs):
    return "ok"


def ask(client, tool, arguments):
    r = client.evaluate_request(
        {
            "agent_id": "agent",
            "session_id": "s",
            "tool": tool,
            "arguments": arguments,
            "auth_token": "token",
        }
    )
    return r.decision, r.reason


ALLOW = (Decision.ALLOW, "ALLOWED")
SCAN_INCOMPLETE = (Decision.DENY, "SCAN_INCOMPLETE")
INVALID = (None, "INVALID_REQUEST")


def nest(levels):
    value = 0
    for _ in range(levels):
        value = [value]
    return value


# ------------------------------------- detector-accepted: outcome unchanged


def test_full_detector_budget_of_control_characters_is_allowed(client):
    # 4 + 999,996 NFKC characters = the detector's 1,000,000; 5,999,980 escaped.
    assert ask(client, "data_tool", {"data": "\x01" * 999_996}) == ALLOW


def test_f1_counterexample_a_is_still_allowed(client):
    # Control characters fill the detector budget; the raw path is 4,092
    # characters of "/\x01/.." and canonicalises to the short base path.
    unit = "/\x01/.."
    path = client.base + unit * ((4096 - len(client.base)) // len(unit))
    budget = 1_000_000 - len("path") - len("data") - len(client.base)
    assert ask(client, "pdata", {"path": path, "data": "\x01" * budget}) == ALLOW


def test_f1_counterexample_b_is_still_allowed(client):
    # 4:1-contracting text fills the detector budget (raw > 3.99M characters).
    greek = "ᾏ"
    path = client.base + "/x/.." * ((4096 - len(client.base)) // 5)
    remaining, parts = 1_000_000 - 8 - len(client.base), []
    while remaining >= 4:
        n = remaining // 4
        parts.append(greek * n)
        remaining -= n
    assert sum(map(len, parts)) + len(path) > 4_000_000  # raw exceeds the 4M total
    assert ask(client, "pdata", {"path": path, "data": parts}) == ALLOW


def test_detector_limits_themselves_are_unaffected(client):
    assert ask(client, "data_tool", {"data": nest(31)}) == ALLOW  # scalar at 32
    assert ask(client, "data_tool", {"data": [0] * 9_998}) == ALLOW  # 10,000 values


# ---------------------- band: SC-01 still decides below the G-2 ceilings


@pytest.mark.parametrize(
    "arguments",
    [
        {"data": nest(32)},  # scalar at depth 33
        {"data": nest(63)},  # scalar at depth 64 (the G-2 ceiling)
        {"data": [0] * 9_999},  # 10,001 values
        {"data": [0] * 99_998},  # 100,000 nodes (the G-2 ceiling)
        {"data": "x" * 1_000_000},
        {"data": "x" * 3_999_996},  # 4,000,000 raw characters with the key
        {"data": "\x01" * 999_998 + "x" * 8},  # exactly 6,000,000 escaped
    ],
    ids=[
        "depth33",
        "depth64",
        "values10001",
        "nodes100000",
        "chars1M",
        "chars4M",
        "enc6M",
    ],
)
def test_requests_between_the_limits_are_still_scan_incomplete(client, arguments):
    assert ask(client, "data_tool", arguments) == SCAN_INCOMPLETE


# --------------------------- beyond a G-2 ceiling: an operational refusal


@pytest.mark.parametrize(
    "arguments",
    [
        {"data": nest(64)},  # scalar at depth 65
        {"data": [0] * 99_999},  # 100,001 nodes
        {"data": "x" * 3_999_997},  # 4,000,001 raw characters
        {"data": "\x01" * 999_998 + "x" * 9},  # 6,000,001 escaped characters
        {"data": [2**64] * 5_001},  # 100,020 large-integer digits
    ],
    ids=["depth65", "nodes100001", "chars4M+1", "enc6M+1", "digits"],
)
def test_requests_beyond_a_ceiling_are_invalid_requests(client, arguments):
    assert ask(client, "data_tool", arguments) == INVALID


def test_long_raw_path_is_an_invalid_request(client):
    assert ask(client, "pdata", {"path": client.base + "/" + "a" * 4096}) == INVALID


# ---------------------- refusals that were already INVALID_REQUEST stay so


class _Int(int):
    pass


def _loop():
    value = []
    value.append(value)
    return value


@pytest.mark.parametrize(
    "value",
    [(1, 2), {1, 2}, b"x", _Int(3), object(), {1: "x"}, _loop(), 2**15_000],
    ids=[
        "tuple",
        "set",
        "bytes",
        "int-subclass",
        "object",
        "int-key",
        "cycle",
        "huge-int",
    ],
)
def test_already_invalid_values_remain_invalid(client, value):
    assert ask(client, "data_tool", {"data": value}) == INVALID
