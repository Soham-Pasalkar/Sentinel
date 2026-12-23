from importlib.metadata import version

import sentinel


def test_package_imports_with_version():
    assert isinstance(sentinel.__version__, str)
    assert sentinel.__version__


def test_installed_metadata_matches_package_version():
    assert version("sentinel-ai") == sentinel.__version__


def test_public_api_is_intentionally_minimal():
    # C-12 (I-33): the client, the types its signatures need, and the
    # exceptions it raises. Nothing else.
    # M-5 adds the approval types the new client methods need (change G).
    assert sorted(sentinel.__all__) == [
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
        "Severity",
        # M-11 (approved): the tenant a client view is bound to.
        "TenantContext",
        "TenantContextError",
        "ToolGrant",
        "__version__",
        "sign_approval",
    ]
    for name in sentinel.__all__:
        assert hasattr(sentinel, name)
