"""Tool registry (C-05; decision record C1.3, FR-010, SEC-014).

The registry is the authoritative source of security-relevant tool metadata
(D-15, approved part). Each registration holds a ``ToolSpec`` and, beside it,
never inside it, the tool's callables: a sync callable, an async callable, or
both (rev. 3, D-12). The registered name is the tool's identity (D-07): names
are unique and a registration can never be replaced or removed.

Rules enforced at registration:

* ``arg_schema`` is required, must be a Pydantic model class and must forbid
  extra fields (D-08). Strict validation of request arguments against it is
  the gateway's job (C-06).
* ``destructive`` is required and must be a ``bool``; there is no default
  (D-06).
* ``path_args`` must name top-level ``str`` fields of the schema (C1.3).
* G-3 (owner-approved 2026-11-18): the name must match
  ``[A-Za-z0-9_-]{1,64}``; the schema may have at most 100 fields and 100
  accepted top-level key candidates (field names, ``str`` aliases,
  ``AliasPath`` and ``AliasChoices`` members, duplicates counted), uses only
  those alias forms, and no key may belong to two fields. The accepted keys
  and their sanitised audit labels are computed once here and cached.
  Registering a path-constrained tool on Windows raises
  ``ConfigurationError`` (D-21); tools without ``path_args`` are unaffected.
* The sync callable must be a plain callable: coroutine, generator and async
  generator functions are refused, because calling them would not run the
  tool body. The async callable must be a coroutine function.

Nothing registered is ever called during registration. Errors carry fixed
text only, never names, schemas or callables (SEC-008). Allowed path
prefixes belong to grants (C-07), not to tool registration.

This module is internal: it is not exported from ``sentinel``.
"""

from __future__ import annotations

import inspect
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ValidationError

from sentinel.audit_shape import (
    SchemaKeys,
    SchemaTooLargeError,
    schema_keys,
    valid_tool_name,
)
from sentinel.definition import DefinitionError, ToolDefinition, build_definition
from sentinel.exceptions import RegistrationError
from sentinel.lint import inspect_texts, schema_texts, skeleton
from sentinel.models import ToolSpec
from sentinel.paths import require_path_support

__all__ = ["RegisteredTool", "ToolRegistry"]


class _Required:
    """Placeholder default for required keywords (``arg_schema``, ``destructive``).

    A missing value must raise ``RegistrationError`` (C-05, D-06, D-08), not
    Python's ``TypeError``, so these keywords keep a default. Compared only by
    identity; its ``repr`` keeps ``help()`` and signatures readable.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "<required>"


_MISSING: Any = _Required()


@dataclass(frozen=True, slots=True)
class RegisteredTool:
    """One registration: the tool's metadata and its entry points."""

    spec: ToolSpec
    sync_fn: Callable[..., Any] | None
    async_fn: Callable[..., Any] | None
    #: Accepted keys and audit labels, computed once at registration (G-3).
    schema_keys: SchemaKeys | None = None
    #: The per-call effect classifier when ``spec.effect == "per_call"`` (M-4).
    effect_fn: Callable[[dict[str, Any]], str] | None = None
    #: The immutable definition snapshot and integrity pins (M-8).
    definition: ToolDefinition | None = None

    @property
    def supports_sync(self) -> bool:
        """Whether the tool has a sync entry point."""
        return self.sync_fn is not None

    @property
    def supports_async(self) -> bool:
        """Whether the tool has an async entry point."""
        return self.async_fn is not None


def _check_sync(fn: object) -> None:
    """Refuse a sync entry point that would not run the tool body."""
    if not callable(fn):
        raise RegistrationError("sync entry point is not callable")
    if (
        inspect.iscoroutinefunction(fn)
        or inspect.isasyncgenfunction(fn)
        or inspect.isgeneratorfunction(fn)
    ):
        raise RegistrationError("sync entry point must be a plain function")


def _check_async(fn: object) -> None:
    """Require a coroutine function as the async entry point."""
    if not inspect.iscoroutinefunction(fn):
        raise RegistrationError("async entry point must be a coroutine function")


class ToolRegistry:
    """In-memory registry of tools, keyed by their unique registered name.

    Registration is thread-safe. There is no API to replace or remove a
    registration (D-07, SEC-014).
    """

    def __init__(self) -> None:
        """Create an empty registry."""
        self._tools: dict[str, RegisteredTool] = {}
        self._lock = threading.Lock()
        self._lookalikes: dict[str, set[str]] = {}

    def register(
        self,
        name: str,
        *,
        arg_schema: type[BaseModel] = _MISSING,
        destructive: bool = _MISSING,
        path_args: tuple[str, ...] = (),
        sync_fn: Callable[..., Any] | None = None,
        async_fn: Callable[..., Any] | None = None,
        effect: str | Callable[[dict[str, Any]], str] | None = None,
        output_trust: str | None = None,
        sensitive_output: bool = False,
        timeout_seconds: float | None = None,
        call_limit: int | None = None,
        limit_group: str | None = None,
        description: str | None = None,
        presentation: dict[str, Any] | None = None,
        origin: dict[str, Any] | None = None,
        integrity_callables: tuple[tuple[str, Any], ...] = (),
        integrity_schemas: tuple[Any, ...] = (),
        remote_verifier: Callable[[], bool] | None = None,
        remote_state: Callable[[], bool] | None = None,
        texts: tuple[str, ...] = (),
    ) -> ToolSpec:
        """Register a tool and return its ``ToolSpec``.

        Args:
            name: the tool's unique name and identity.
            arg_schema: Pydantic model class for the arguments; must forbid
                extra fields. Required.
            destructive: whether the tool is destructive. Required, no default.
            path_args: names of top-level ``str`` schema fields holding paths.
            sync_fn: the sync entry point, if any.
            async_fn: the async entry point (a coroutine function), if any.
            effect: what the tool can do with data (M-4): ``"external"``,
                ``"internal"``, ``"none"``, or a callable given a copy of the
                authorised arguments that returns one of these per call.
                ``None`` (undeclared) is treated as external in a labelled
                session.
            output_trust: ``"trusted"``, ``"untrusted"`` or ``None``
                (unknown provenance).
            sensitive_output: whether the output may contain sensitive data.
            timeout_seconds: the tool's time limit per call (M-6).
            call_limit: at most this many calls per session (M-6), shared by
                every tool in ``limit_group`` (default: this tool's name);
                every tool of a group must declare the same limit.
            limit_group: the group sharing ``call_limit``.
            description: the model-facing description to pin (M-8).
            presentation: internal: the adapter's model-facing presentation.
            origin: internal: an MCP origin (server identity, remote name).
            integrity_callables: internal: further callables to pin (labelled).
            integrity_schemas: internal: further schema classes to pin.
            remote_verifier: internal: a check run before each entry.
            remote_state: internal: a cheap trusted-state check at evaluation.
            texts: internal: further definition texts to inspect (advisory).

        Raises:
            RegistrationError: a required field is missing; the name is not a
                non-empty ``str``, does not match ``[A-Za-z0-9_-]{1,64}`` or is
                already registered; the metadata is invalid; the schema exceeds
                the G-3 key bounds or uses unsupported aliases; or no valid
                entry point is given.
            ConfigurationError: a path-constrained tool on Windows (D-21).
        """
        if type(name) is not str or not name:
            raise RegistrationError("tool name must be a non-empty string")
        if not valid_tool_name(name):
            raise RegistrationError("tool name must match [A-Za-z0-9_-]{1,64}")
        if arg_schema is _MISSING:
            raise RegistrationError("arg_schema is required")
        if destructive is _MISSING:
            raise RegistrationError("destructive must be declared explicitly")
        if sync_fn is None and async_fn is None:
            raise RegistrationError("a sync or async entry point is required")
        if sync_fn is not None:
            _check_sync(sync_fn)
        if async_fn is not None:
            _check_async(async_fn)
        if effect == "per_call":
            raise RegistrationError("invalid tool metadata")
        effect_fn = None
        if callable(effect) and type(effect) is not str:
            effect_fn, effect = effect, "per_call"
        try:
            spec = ToolSpec(
                name=name,
                arg_schema=arg_schema,
                destructive=destructive,
                path_args=path_args,
                effect=effect,
                output_trust=output_trust,
                sensitive_output=sensitive_output,
                timeout_seconds=timeout_seconds,
                call_limit=call_limit,
                limit_group=(
                    (limit_group or name) if call_limit is not None else limit_group
                ),
            )
        except ValidationError:
            # Input values are hidden, but field names and rule text are not
            # needed by callers; keep the message fixed (SEC-008).
            raise RegistrationError("invalid tool metadata") from None
        if spec.path_args:
            require_path_support()
        try:
            keys = schema_keys(spec.arg_schema, spec.path_args)
        except SchemaTooLargeError:
            raise RegistrationError(
                "arg_schema exceeds the key bounds or uses unsupported aliases"
            ) from None
        if description is not None and type(description) is not str:
            raise RegistrationError("description must be a string or None")
        shown = {"description": description, **(presentation or {})}
        try:
            json_schema = spec.arg_schema.model_json_schema(mode="validation")
            findings = inspect_texts(
                [
                    *([shown["description"]] if shown["description"] else []),
                    *schema_texts(json_schema),
                    *schema_texts(shown.get("facing_schema")),
                    *texts,
                ]
            )
            definition = build_definition(
                spec=spec,
                sync_fn=sync_fn,
                async_fn=async_fn,
                effect_fn=effect_fn,
                presentation=shown,
                origin=origin,
                extra_callables=integrity_callables,
                extra_schemas=integrity_schemas,
                findings=findings,
                remote_verifier=remote_verifier,
                remote_state=remote_state,
            )
        except DefinitionError:
            raise RegistrationError(
                "the tool definition cannot be fingerprinted"
            ) from None
        except Exception:  # noqa: BLE001 - e.g. a schema with no JSON schema
            raise RegistrationError(
                "the tool definition cannot be fingerprinted"
            ) from None
        tool = RegisteredTool(
            spec=spec,
            sync_fn=sync_fn,
            async_fn=async_fn,
            schema_keys=keys,
            effect_fn=effect_fn,
            definition=definition,
        )
        with self._lock:
            if name in self._tools:
                raise RegistrationError("tool name is already registered")
            if spec.limit_group is not None:
                for other in self._tools.values():
                    if (
                        other.spec.limit_group == spec.limit_group
                        and other.spec.call_limit != spec.call_limit
                    ):
                        raise RegistrationError(
                            "every tool of a limit group must declare the same limit"
                        )
            mine = skeleton(name)
            for other in self._tools:
                if other != name and skeleton(other) == mine:
                    self._lookalikes.setdefault(other, set()).add(name)
                    self._lookalikes.setdefault(name, set()).add(other)
            self._tools[name] = tool
        return spec

    def findings(self, name: str) -> tuple[str, ...]:
        """Advisory codes for a registered tool (M-8); never an authority."""
        tool = self._tools.get(name) if type(name) is str else None
        if tool is None or tool.definition is None:
            return ()
        codes = set(tool.definition.findings)
        with self._lock:
            if self._lookalikes.get(name):
                codes.add("lookalike_name")
        return tuple(sorted(codes))

    def lookalikes(self, name: str) -> tuple[str, ...]:
        """Registered names whose ASCII skeleton matches ``name``'s."""
        with self._lock:
            return tuple(sorted(self._lookalikes.get(name, ())))

    def lookup(self, name: str) -> RegisteredTool | None:
        """Return the registration for ``name``, or ``None`` if there is none."""
        if type(name) is not str:
            return None
        return self._tools.get(name)

    def specs(self) -> tuple[ToolSpec, ...]:
        """Return every registered ``ToolSpec``, in registration order."""
        with self._lock:
            return tuple(tool.spec for tool in self._tools.values())
