"""Pipeline configuration (C-11; interpretation I-31).

``SentinelConfig`` carries the audit store path (D-11), the identity
credential requirement (D-04, I-6), the ``tool_call_id`` guard defaults
(D-31) and the output mediation settings (C-14; the mode default ``redact``
is the recorded D-19 rule, pending owner confirmation of the M3 mode).
Invalid values raise ``ConfigurationError``. This module is internal.
"""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    ValidationError,
    model_validator,
)

from sentinel.approval import (
    DEFAULT_APPROVAL_TTL_SECONDS,
    DEFAULT_MAX_PENDING_APPROVALS,
    DEFAULT_MAX_PENDING_PER_AGENT,
    DEFAULT_MAX_PENDING_PER_SESSION,
)
from sentinel.exceptions import ConfigurationError
from sentinel.flow import (
    DEFAULT_MAX_SESSIONS,
    DEFAULT_MAX_SESSIONS_PER_AGENT,
    DEFAULT_SESSION_TTL_SECONDS,
)
from sentinel.output import (
    DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_MAX_OUTPUT_DEPTH,
    DEFAULT_MAX_OUTPUT_NODES,
)
from sentinel.proxy import DEFAULT_GUARD_CAPACITY, DEFAULT_GUARD_TTL_SECONDS
from sentinel.store import DEFAULT_AUDIT_DB_PATH

__all__ = ["SentinelConfig"]


class SentinelConfig(BaseModel):
    """Settings for ``build_pipeline``."""

    model_config = ConfigDict(
        frozen=True, strict=True, extra="forbid", hide_input_in_errors=True
    )

    audit_db_path: Annotated[str, Field(min_length=1)] = DEFAULT_AUDIT_DB_PATH
    require_credentials: bool = True
    guard_ttl_seconds: Annotated[float, Field(gt=0, allow_inf_nan=False)] = (
        DEFAULT_GUARD_TTL_SECONDS
    )
    guard_capacity: Annotated[int, Field(gt=0)] = DEFAULT_GUARD_CAPACITY
    output_mode: Literal["redact", "block"] = "redact"
    max_output_chars: Annotated[int, Field(gt=0)] = DEFAULT_MAX_OUTPUT_CHARS
    max_output_depth: Annotated[int, Field(gt=0)] = DEFAULT_MAX_OUTPUT_DEPTH
    max_output_nodes: Annotated[int, Field(gt=0)] = DEFAULT_MAX_OUTPUT_NODES
    #: M-4 information flow (proposed AR-2/AR-3; the default is pending owner
    #: confirmation). ``"off"`` keeps the v1 policy rows exactly.
    information_flow: Literal["off", "enforce", "strict"] = "enforce"
    max_sessions: Annotated[int, Field(gt=0)] = DEFAULT_MAX_SESSIONS
    max_sessions_per_agent: Annotated[int, Field(gt=0)] = DEFAULT_MAX_SESSIONS_PER_AGENT
    session_ttl_seconds: Annotated[float, Field(gt=0, allow_inf_nan=False)] = (
        DEFAULT_SESSION_TTL_SECONDS
    )
    #: M-5 approval tickets (opened only once an approver is registered).
    approval_ttl_seconds: Annotated[float, Field(gt=0, allow_inf_nan=False)] = (
        DEFAULT_APPROVAL_TTL_SECONDS
    )
    max_pending_approvals: Annotated[int, Field(gt=0)] = DEFAULT_MAX_PENDING_APPROVALS
    max_pending_approvals_per_session: Annotated[int, Field(gt=0)] = (
        DEFAULT_MAX_PENDING_PER_SESSION
    )
    max_pending_approvals_per_agent: Annotated[int, Field(gt=0)] = (
        DEFAULT_MAX_PENDING_PER_AGENT
    )
    #: M-6 resource governance (see ``sentinel.resources``). Budgets and
    #: concurrency are always on; rate limits are opt-in (set rate and burst).
    max_calls_per_session: Annotated[int, Field(gt=0)] = 10_000
    #: ``None``: the same as ``max_calls_per_session``.
    max_external_calls_per_session: Annotated[int, Field(gt=0)] | None = None
    max_calls_per_agent_window: Annotated[int, Field(gt=0)] = 100_000
    agent_window_seconds: Annotated[float, Field(gt=0, allow_inf_nan=False)] = 3_600.0
    max_concurrent_per_session: Annotated[int, Field(gt=0)] = 32
    max_concurrent_per_agent: Annotated[int, Field(gt=0)] = 128
    session_rate_per_second: (
        Annotated[float, Field(gt=0, allow_inf_nan=False)] | None
    ) = None
    session_burst: Annotated[int, Field(gt=0)] | None = None
    agent_rate_per_second: Annotated[float, Field(gt=0, allow_inf_nan=False)] | None = (
        None
    )
    agent_burst: Annotated[int, Field(gt=0)] | None = None
    #: M-7 delegation bounds: chain length, live capabilities (total and per
    #: root session) and the longest lifetime of a root delegation.
    max_delegation_depth: Annotated[int, Field(gt=0, le=16)] = 3
    max_delegations: Annotated[int, Field(gt=0)] = 10_000
    max_delegations_per_session: Annotated[int, Field(gt=0)] = 256
    max_delegation_ttl_seconds: Annotated[float, Field(gt=0, allow_inf_nan=False)] = (
        3_600.0
    )
    default_tool_timeout_seconds: (
        Annotated[float, Field(gt=0, allow_inf_nan=False)] | None
    ) = 300.0
    #: M-10 audit hash chain (``audit_chain`` side table; opt-in, so the v1
    #: file layout is unchanged unless enabled). Checkpoints need a path
    #: outside the audit store and a key of at least 32 characters.
    audit_chain: bool = False
    audit_checkpoint_path: Annotated[str, Field(min_length=1)] | None = None
    audit_checkpoint_every: Annotated[int, Field(gt=0, le=10_000_000)] = 1_000
    audit_checkpoint_key: SecretStr | None = None
    audit_checkpoint_key_id: Annotated[
        str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    ] = "k1"

    @model_validator(mode="after")
    def _check_chain(self) -> SentinelConfig:
        """Checkpoint settings belong together and outside the store (M-10)."""
        path, key = self.audit_checkpoint_path, self.audit_checkpoint_key
        if (path is None) != (key is None):
            raise ValueError("checkpoints need both a path and a key")
        if path is not None:
            if not self.audit_chain:
                raise ValueError("checkpoints need the audit chain")
            if key is not None and len(key.get_secret_value()) < 32:
                raise ValueError("the checkpoint key is too short")
            if Path(path).absolute() == Path(self.audit_db_path).absolute() or (
                Path(path).name.startswith(Path(self.audit_db_path).name)
                and Path(path).absolute().parent
                == Path(self.audit_db_path).absolute().parent
            ):
                raise ValueError("checkpoints must be kept outside the audit store")
        return self

    @model_validator(mode="after")
    def _check_resources(self) -> SentinelConfig:
        """Reject contradictory resource settings here, not at first use (M-6)."""
        for rate, burst in (
            (self.session_rate_per_second, self.session_burst),
            (self.agent_rate_per_second, self.agent_burst),
        ):
            if (rate is None) != (burst is None):
                raise ValueError("a rate limit needs both rate and burst")
        external = self.max_external_calls_per_session
        if external is not None and external > self.max_calls_per_session:
            raise ValueError("external calls cannot exceed all calls")
        return self

    def __init__(self, /, **data: Any) -> None:
        """Validate the settings; raise ``ConfigurationError`` if invalid."""
        try:
            super().__init__(**data)
        except ValidationError:
            raise ConfigurationError("invalid Sentinel configuration") from None
