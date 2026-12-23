"""G-2 cost regressions and the symlink residual (T-22; addendum rev. 2 §8).

Uses only ``SentinelClient`` and ``sentinel.paths``, so it also runs against
pre-G-2 code. The cases below were measured before G-2: a 498,112-character
path took 9.6 s and was ALLOWED; 4,000 integers of about 4,300 digits took
4.7 s and were ALLOWED; deep nesting was refused only at a stack-dependent
RecursionError. Ceilings are generous regression guards, not proofs.

The symlink tests record a documented residual: the 4,096-character rule
bounds the request's own path text, not symlink expansion. They count
``lstat`` calls rather than time, and they assert only safe outcomes.
"""

import os
import sys
import time
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import Decision, SentinelClient, SentinelConfig, paths
from sentinel.models import ToolGrant
from sentinel.policy import SecurityPolicy

INVALID = (None, "INVALID_REQUEST")
CEILING = 2.0  # seconds; refusals measured in microseconds to milliseconds


class DataArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: Any = None


class PathArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str


@pytest.fixture
def client(tmp_path):
    base = os.path.realpath(tmp_path)
    c = SentinelClient(
        SecurityPolicy(version="g2-cost"),
        SentinelConfig(audit_db_path=os.path.join(base, "audit.db")),
    )
    c.register_tool("data_tool", arg_schema=DataArgs, destructive=False, sync_fn=_ok)
    c.register_tool(
        "read", arg_schema=PathArgs, destructive=False, path_args=("path",), sync_fn=_ok
    )
    c.register_agent(
        "agent",
        credential=SecretStr("token"),
        grants=[
            ToolGrant(tool="data_tool"),
            ToolGrant(tool="read", allowed_path_prefixes=(base,)),
        ],
    )
    c.base = base
    yield c
    c.close()


def _ok(**kwargs):
    return "ok"


def ask(client, tool, arguments):
    started = time.perf_counter()
    r = client.evaluate_request(
        {
            "agent_id": "agent",
            "session_id": "s",
            "tool": tool,
            "arguments": arguments,
            "auth_token": "token",
        }
    )
    return (r.decision, r.reason), time.perf_counter() - started


def nest(levels):
    value = 0
    for _ in range(levels):
        value = [value]
    return value


def dag(width, levels):
    value = 1
    for _ in range(levels):
        value = [value] * width
    return value


@pytest.mark.parametrize(
    ("tool", "build"),
    [
        ("read", lambda base: {"path": base + "/a" * 249_000}),  # 9.6 s ALLOW before
        ("data_tool", lambda base: {"data": [2**14_280 - 1] * 4_000}),  # 4.7 s ALLOW
        ("data_tool", lambda base: {"data": nest(950)}),
        ("data_tool", lambda base: {"data": dag(10, 6)}),  # 10**6 leaves
        ("data_tool", lambda base: {"data": "\x01" * 3_999_995 + "\U0001f600"}),
        ("data_tool", lambda base: {"data": list(range(10_000_000))}),
        ("data_tool", lambda base: {"data": "a" * 50_000_000}),
    ],
    ids=[
        "long-path",
        "large-ints",
        "depth950",
        "dag",
        "escape-heavy",
        "huge-list",
        "huge-str",
    ],
)
def test_measured_t22_cases_are_refused_quickly(client, tool, build):
    arguments = build(client.base)
    outcome, elapsed = ask(client, tool, arguments)
    assert outcome == INVALID
    assert elapsed < CEILING


def test_accepted_request_at_the_node_ceiling_stays_cheap(client):
    outcome, elapsed = ask(client, "data_tool", {"data": [0] * 99_998})
    assert outcome == (Decision.DENY, "SCAN_INCOMPLETE")
    assert elapsed < CEILING


# ------------------------------------------------------ symlink residual


def _counting_lstat(monkeypatch):
    counter = {"n": 0}
    real = os.lstat

    def lstat(path, *args, **kwargs):
        counter["n"] += 1
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)
    return counter


def test_link_free_path_work_is_bounded_by_its_own_length(monkeypatch, tmp_path):
    base = os.path.realpath(tmp_path)
    path = (base + "/x" * 2100)[:4096]
    counter = _counting_lstat(monkeypatch)
    paths.canonicalise(path)
    assert counter["n"] <= 2_050  # one lstat per component, ~2,000 components


def test_path_is_resolved_at_most_twice_per_request(client, monkeypatch):
    target = os.path.join(client.base, "f.txt")
    with open(target, "w"):
        pass
    calls = []
    real = os.path.realpath

    def spy(path, *args, **kwargs):
        calls.append(path)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os.path, "realpath", spy)
    outcome, _ = ask(client, "read", {"path": target})
    assert outcome == (Decision.ALLOW, "ALLOWED")
    assert len(calls) == 2  # gateway canonicalisation and proxy re-verification
    calls.clear()
    outcome, _ = ask(client, "read", {"path": "/etc/hosts"})
    assert outcome == (Decision.DENY, "RESTRICTED_PATH")
    assert len(calls) == 1


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symlinks")
def test_symlink_chain_outcome_is_safe_and_recorded(client, record_property):
    # A short path whose resolution follows 1,200 links: the 4,096 rule does
    # not bound this (documented residual). Python 3.11/3.12 stop at the
    # recursion limit (INTERNAL_ERROR); 3.13 resolves the chain.
    chain = os.path.join(client.base, "chain")
    os.mkdir(chain)
    os.mkdir(os.path.join(chain, "end"))
    for i in range(1_200):
        target = f"l{i + 1}" if i + 1 < 1_200 else "end"
        os.symlink(target, os.path.join(chain, f"l{i}"))
    outcome, elapsed = ask(client, "read", {"path": os.path.join(chain, "l0", "f")})
    record_property("python", sys.version.split()[0])
    record_property("symlink_chain_outcome", repr(outcome))
    assert outcome in {
        (None, "INTERNAL_ERROR"),
        (Decision.ALLOW, "ALLOWED"),
        (None, "RESTRICTED_PATH"),
    }
    assert elapsed < 30.0
