"""Sentinel: a runtime security layer between AI agents and the tools they invoke.

The supported entry point is ``SentinelClient``: register tools, register
agents with whole-tool grants, then evaluate each tool call. A call runs only
if policy allows it, and every step is recorded in an append-only (through
Sentinel's API only, not tamper-proof) local audit log.

Pre-release: detection (C-13), output filtering (C-14), rate limits (C-15)
and framework adapters (C-16) are not implemented yet. See the README for
limitations. Everything not listed in ``__all__`` is internal.
"""

from sentinel.approval import (
    ApprovalError,
    ApprovalRequest,
    ApprovalResponse,
    Approver,
    sign_approval,
)
from sentinel.client import AuditEvent, SentinelClient
from sentinel.config import SentinelConfig
from sentinel.delegation import DelegationError, DelegationToken
from sentinel.exceptions import (
    AuditUnavailableError,
    ConfigurationError,
    InvalidRequestError,
    RegistrationError,
    SentinelError,
)
from sentinel.models import Decision, Execution, PipelineResult, Severity, ToolGrant
from sentinel.policy import SecurityPolicy
from sentinel.tenancy import TenantContext, TenantContextError

__all__ = [
    "ApprovalError",
    "ApprovalRequest",
    "ApprovalResponse",
    "Approver",
    "AuditEvent",
    "AuditUnavailableError",
    "ConfigurationError",
    "Decision",
    "DelegationError",
    "DelegationToken",
    "Execution",
    "InvalidRequestError",
    "PipelineResult",
    "RegistrationError",
    "SecurityPolicy",
    "SentinelClient",
    "SentinelConfig",
    "SentinelError",
    "TenantContext",
    "TenantContextError",
    "Severity",
    "ToolGrant",
    "__version__",
    "sign_approval",
]

__version__ = "0.1.0.dev0"
