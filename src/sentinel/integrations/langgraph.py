"""LangGraph and LangChain adapter (C-16; FR-021, FR-022, FR-025; D-12 Design B).

``wrap_tools`` replaces LangChain tools with Sentinel-enforced tools. Each
original callable is registered with the ``SentinelClient`` and becomes
reachable **only through the proxy** (C3.5 rule 2). The replacement keeps the
original name, description, argument schema, sync/async shape,
``return_direct`` and ``response_format``. Every call is evaluated by
Sentinel, with the agent and session bound here, at wrap time, by trusted
application code (C1.2), and the framework's ``tool_call_id`` used for the
duplicate-call guard (D-31).

What the model sees (C3.5 rules 3-5; D-26), never an exception:

* ALLOW with released output: the original's return value, unchanged
  (``str``, ``ToolMessage``, ``Command``, or a content/artifact tuple);
* DENY or REQUIRE_APPROVAL: ``"blocked: <REASON>"``;
* an operational refusal before the tool ran: ``"not executed: <CODE>"``;
* after the tool ran, without released output: ``"tool failed (execution may
  have occurred)"`` when the tool raised, else ``"output withheld (execution
  may have occurred)"``.

**The guard.** LangGraph tool-call interceptors (``ToolNode(wrap_tool_call=...)``
and ``create_agent`` middleware) can replace the tool object of a call
(``request.override(tool=...)``), which would run an unwrapped tool.
``sentinel_guard`` / ``asentinel_guard`` / ``SentinelGuardMiddleware`` refuse,
as the innermost layer, any call whose tool is not one of the given Sentinel
tools. Use ``protected_tool_node`` (ToolNode) or ``with_sentinel_guard``
(``create_agent`` middleware, guard last). Guard refusals are logged; they
are **not yet audited** (pending owner decision A, engineering blueprint §5).

**Not covered** (documented residuals): a caching interceptor that answers
without executing never reaches Sentinel (no side effect occurs, but a cached
output can be served to another call); provider built-in tools and code the
application runs outside the returned tools are outside the boundary.

Supported patterns (C3.2), else refused at wrap time with ``ConfigurationError``:
``StructuredTool`` with ``func`` and/or ``coroutine`` whose only injected
parameter is ``InjectedToolCallId``; a Pydantic argument schema (or an
explicit ``ToolMetadata.arg_schema``); no reserved argument names.

Tested against the approved baseline: langgraph 1.2.18, langgraph-prebuilt
1.1.1, langchain-core 1.7.1, langchain 1.4.7 (NFR-019).
"""

from __future__ import annotations

import asyncio
import contextvars
import datetime as _dt
import decimal
import enum
import logging
import math
import pathlib
import threading
import types
import typing
import uuid
import weakref
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any

try:
    from langchain_core.messages import ToolMessage
    from langchain_core.tools import (
        BaseTool,
        InjectedToolCallId,
        StructuredTool,
        ToolException,
    )
    from langgraph.types import Command
    from pydantic import (
        BaseModel,
        ConfigDict,
        Field,
        SecretStr,
        TypeAdapter,
        create_model,
    )
except ImportError as exc:  # pragma: no cover - exercised only without the extra
    raise ImportError(
        "sentinel.integrations.langgraph needs the 'langgraph' extra: "
        "pip install 'sentinel-ai[langgraph]'"
    ) from exc

from sentinel.audit_shape import valid_tool_name
from sentinel.client import SentinelClient, TenantClient
from sentinel.definition import pin_schema, presentation_digest
from sentinel.delegation import DelegationToken
from sentinel.exceptions import ConfigurationError
from sentinel.flow import EFFECTS
from sentinel.models import RESERVED_ARGUMENT_KEYS, Decision, Execution
from sentinel.output import OutputBlocked, _register_output_type

__all__ = [
    "SentinelGuardMiddleware",
    "ToolMetadata",
    "asentinel_guard",
    "coverage_report",
    "protected_tool_node",
    "sentinel_guard",
    "with_sentinel_guard",
    "wrap_tools",
]

_LOG = logging.getLogger(__name__)

#: The guard's model-visible refusal (C3.5 rule 3 form; pending decision A).
UNPROTECTED_TEXT = "not executed: UNPROTECTED_TOOL"
TOOL_FAILED_TEXT = "tool failed (execution may have occurred)"
WITHHELD_TEXT = "output withheld (execution may have occurred)"

#: Every tool object this adapter produced, by identity (LangChain tools are
#: unhashable Pydantic models). Weak: wrapped tools may be created per session.
_PROTECTED: weakref.WeakValueDictionary[int, BaseTool] = weakref.WeakValueDictionary()


#: Contract A: protected tool id -> (client ref, agent id, session id).
_BINDING: dict[int, tuple[weakref.ref[SentinelClient], str, str]] = {}


def _is_protected(tool: object) -> bool:
    """Whether ``tool`` is exactly an object produced by ``wrap_tools``."""
    return _PROTECTED.get(id(tool)) is tool


#: Per client: tool name -> the original tool object registered under it.
_REGISTERED: weakref.WeakKeyDictionary[SentinelClient, dict[str, BaseTool]] = (
    weakref.WeakKeyDictionary()
)
_REGISTER_LOCK = threading.Lock()
#: The framework's tool_call_id, handed to the registered shim at invocation
#: only (C3.5 rule 1); set and reset around each evaluation, per thread/task.
_CALL_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "sentinel_tool_call_id", default=None
)


# ----------------------------------------------------- output mediation (C-14)
#
# The core mediator releases only plain data. These handlers let it inspect
# the two framework types a tool may legitimately return, and rebuild them
# from inspected values only (a fresh object: nothing the tool keeps a
# reference to can change after inspection).


def _mediate_tool_message(message: Any, visit: Callable[[Any], Any]) -> Any:
    """A ``ToolMessage`` answering **this** call only; every field inspected."""
    expected = _CALL_ID.get()
    if expected is None or message.tool_call_id != expected:
        # Answering another call (or none) would let a tool's result stand
        # in for a different tool call (C-14 invalid structure).
        raise OutputBlocked("invalid_structure")
    if message.status not in ("success", "error"):
        raise OutputBlocked("invalid_structure")
    return ToolMessage(
        content=visit(message.content),
        artifact=visit(message.artifact),
        tool_call_id=expected,
        status=message.status,
        name=visit(message.name),
        id=visit(message.id),
        additional_kwargs=visit(message.additional_kwargs),
        response_metadata=visit(message.response_metadata),
    )


def _mediate_command(command: Any, visit: Callable[[Any], Any]) -> Any:
    """A ``Command`` whose update, goto and resume are inspected data.

    Messages in ``update`` must be ``ToolMessage``s for this call: any other
    message type (for example an ``AIMessage`` carrying ``tool_calls``) would
    let a tool result inject the next tool call, so it is withheld. ``Send``
    objects and other non-data values are withheld too (unsupported type).
    """
    if command.graph not in (None, Command.PARENT):
        raise OutputBlocked("invalid_structure")
    return Command(
        graph=command.graph,
        update=visit(command.update),
        resume=visit(command.resume),
        goto=visit(command.goto),
    )


_register_output_type(ToolMessage, _mediate_tool_message)
_register_output_type(Command, _mediate_command)


@dataclass(frozen=True)
class ToolMetadata:
    """Security metadata for one tool (C1.3), supplied by trusted code.

    ``arg_schema``: an explicit Sentinel schema (must forbid extra fields);
    by default one is derived from the tool's model-visible arguments.
    ``effect``, ``output_trust`` and ``sensitive_output``: the M-4
    information-flow declarations, as for ``SentinelClient.register_tool``.
    """

    destructive: bool
    path_args: tuple[str, ...] = ()
    arg_schema: type[BaseModel] | None = None
    effect: str | Callable[[dict[str, Any]], str] | None = None
    output_trust: str | None = None
    sensitive_output: bool = False
    timeout_seconds: float | None = None
    call_limit: int | None = None
    limit_group: str | None = None


@dataclass(frozen=True)
class _Plan:
    """What wrap time established about one tool."""

    original: StructuredTool
    meta: ToolMetadata
    schema: type[BaseModel]  # the tool's own argument schema
    strict: type[BaseModel]  # Sentinel's schema (model-visible fields only)
    visible: tuple[str, ...]  # model-visible argument names
    injected_id: str | None  # the original's InjectedToolCallId parameter


# ------------------------------------------------------------- wrap time


def _is_call_id(field: Any) -> bool:
    return any(
        m is InjectedToolCallId or isinstance(m, InjectedToolCallId)
        for m in field.metadata
    )


#: Types Pydantic serialises to a JSON string in ``mode="json"``.
_AS_STRING = (
    _dt.datetime,
    _dt.date,
    _dt.time,
    _dt.timedelta,
    uuid.UUID,
    decimal.Decimal,
    pathlib.PurePath,
    bytes,
)
_JSON_SCALARS = (str, int, float, bool, type(None))
_ANY_JSON = TypeAdapter(Any)


def _json_twin(annotation: Any, owner: str, depth: int = 0) -> Any:
    """The JSON form of ``annotation``: what Sentinel strictly validates.

    Sentinel evaluates the JSON values of the arguments (``model_dump(mode=
    "json")``) and its gateway validates strictly (D-08), so its schema must
    describe that form. Unrecognised annotations are refused at wrap time.
    """
    if depth > 16:
        raise ConfigurationError(f"tool {owner!r}: argument types nest too deeply")
    if annotation is Any or annotation in _JSON_SCALARS or annotation in (list, dict):
        return annotation
    if isinstance(annotation, type):
        if issubclass(annotation, enum.Enum):
            values = tuple(member.value for member in annotation)
            if all(type(v) is str for v in values) or all(
                type(v) is int for v in values
            ):
                return typing.Literal[values]  # type: ignore[valid-type]
            raise ConfigurationError(f"tool {owner!r}: enum values must be str or int")
        if issubclass(annotation, _AS_STRING):
            return str
        if issubclass(annotation, BaseModel):
            return create_model(
                f"{owner}_{annotation.__name__}Json",
                __config__=ConfigDict(extra="forbid"),
                **{
                    name: (_json_twin(f.annotation, owner, depth + 1), _json_default(f))
                    for name, f in annotation.model_fields.items()
                },
            )
    origin = typing.get_origin(annotation)
    args = typing.get_args(annotation)
    if origin is typing.Annotated:
        return _json_twin(args[0], owner, depth + 1)
    if origin is typing.Literal:
        return annotation
    if origin in (list, set, frozenset) and len(args) == 1:
        return list[_json_twin(args[0], owner, depth + 1)]  # type: ignore[misc]
    if origin is tuple and len(args) == 2 and args[1] is Ellipsis:
        return list[_json_twin(args[0], owner, depth + 1)]  # type: ignore[misc]
    if origin is dict and len(args) == 2 and args[0] is str:
        return dict[str, _json_twin(args[1], owner, depth + 1)]  # type: ignore[misc]
    if origin in (typing.Union, types.UnionType):
        # Built at runtime from the members, so ``X | Y`` cannot be written here.
        return typing.Union[tuple(_json_twin(a, owner, depth + 1) for a in args)]  # type: ignore[misc]  # noqa: UP007
    raise ConfigurationError(
        f"tool {owner!r}: unsupported argument type; pass ToolMetadata.arg_schema"
    )


def _json_default(field: Any) -> Any:
    """Required stays required; otherwise the default, in its JSON form."""
    if field.is_required():
        return ...
    if field.default_factory is not None:
        factory = field.default_factory
        return Field(
            default_factory=lambda: _ANY_JSON.dump_python(factory(), mode="json")
        )
    return _ANY_JSON.dump_python(field.default, mode="json")


def _derived_schema(
    name: str, schema: type[BaseModel], visible: tuple[str, ...]
) -> type[BaseModel]:
    """Sentinel's strict schema over the JSON form of the visible arguments."""
    fields: dict[str, Any] = {}
    for field_name in visible:
        field = schema.model_fields[field_name]
        twin = _json_twin(field.annotation, name)
        # Unchanged JSON types keep their constraints (lengths, ranges, ...).
        fields[field_name] = (
            (twin, field) if twin is field.annotation else (twin, _json_default(field))
        )
    return create_model(
        f"{name}SentinelArgs", __config__=ConfigDict(extra="forbid"), **fields
    )


def _plan(tool: object, meta: ToolMetadata | None) -> _Plan:
    if isinstance(tool, dict) or not isinstance(tool, BaseTool):
        raise ConfigurationError("only LangChain tools can be wrapped")
    if not isinstance(tool, StructuredTool) or (
        tool.func is None and tool.coroutine is None
    ):
        raise ConfigurationError(
            f"tool {tool.name!r}: only function tools (func/coroutine) are supported"
        )
    if _is_protected(tool):
        raise ConfigurationError(f"tool {tool.name!r} is already a Sentinel tool")
    if not valid_tool_name(tool.name):
        raise ConfigurationError("tool name must match [A-Za-z0-9_-]{1,64}")
    if meta is None:
        raise ConfigurationError(f"tool {tool.name!r} has no Sentinel metadata")
    if type(meta) is not ToolMetadata:
        raise ConfigurationError("metadata values must be ToolMetadata")
    if not (
        meta.effect is None
        or (type(meta.effect) is str and meta.effect in EFFECTS)
        or (callable(meta.effect) and type(meta.effect) is not str)
    ):
        raise ConfigurationError(f"tool {tool.name!r}: invalid effect")
    if meta.output_trust not in (None, "trusted", "untrusted"):
        raise ConfigurationError(f"tool {tool.name!r}: invalid output_trust")
    if type(meta.sensitive_output) is not bool:
        raise ConfigurationError(f"tool {tool.name!r}: invalid sensitive_output")
    timeout = meta.timeout_seconds
    if timeout is not None and not (
        type(timeout) in (int, float) and math.isfinite(timeout) and timeout > 0
    ):
        raise ConfigurationError(f"tool {tool.name!r}: invalid timeout_seconds")
    if meta.call_limit is not None and not (
        type(meta.call_limit) is int and meta.call_limit > 0
    ):
        raise ConfigurationError(f"tool {tool.name!r}: invalid call_limit")
    if meta.limit_group is not None and not (
        type(meta.limit_group) is str and meta.limit_group
    ):
        raise ConfigurationError(f"tool {tool.name!r}: invalid limit_group")
    schema = tool.args_schema
    if not (isinstance(schema, type) and issubclass(schema, BaseModel)):
        raise ConfigurationError(
            f"tool {tool.name!r}: a Pydantic argument schema is required"
        )
    visible = tuple(tool.tool_call_schema.model_fields)
    injected = [n for n in schema.model_fields if n not in visible]
    injected_id = None
    for name in injected:
        if not _is_call_id(schema.model_fields[name]):
            # InjectedState, InjectedStore, ToolRuntime, ... (C3.2): values the
            # framework would supply without Sentinel evaluating them.
            raise ConfigurationError(
                f"tool {tool.name!r}: only InjectedToolCallId may be injected"
            )
        if injected_id is not None:
            raise ConfigurationError(f"tool {tool.name!r}: two injected call ids")
        injected_id = name
    reserved = RESERVED_ARGUMENT_KEYS.intersection(visible)
    if reserved:
        raise ConfigurationError(
            f"tool {tool.name!r}: argument names reserved for identity"
        )
    strict = meta.arg_schema or _derived_schema(tool.name, schema, visible)
    return _Plan(tool, meta, schema, strict, visible, injected_id)


def _shims(plan: _Plan) -> tuple[Callable[..., Any] | None, Callable[..., Any] | None]:
    """The callables Sentinel's proxy invokes: re-parse, add the call id, call."""
    original, schema, injected_id = plan.original, plan.schema, plan.injected_id

    def parsed(arguments: dict[str, Any]) -> dict[str, Any]:
        # The evaluated JSON values, parsed by the tool's own schema exactly as
        # LangChain would before calling it (nested models restored).
        model = schema.model_validate(
            {**arguments, **({injected_id: ""} if injected_id else {})}
        )
        values = {name: getattr(model, name) for name in arguments}
        if injected_id is not None:
            values[injected_id] = _CALL_ID.get()
        return values

    sync = None
    if original.func is not None:
        func = original.func

        def sync(**arguments: Any) -> Any:
            return func(**parsed(arguments))

    run_async = None
    if original.coroutine is not None:
        coroutine = original.coroutine

        async def run_async(**arguments: Any) -> Any:
            return await coroutine(**parsed(arguments))

    return sync, run_async


def _register(client: SentinelClient, plan: _Plan) -> None:
    """Register once per client; reuse only for the very same original object."""
    shown = _presentation(plan.original)
    with _REGISTER_LOCK:
        known = _REGISTERED.setdefault(client, {})
        previous = known.get(plan.original.name)
        if previous is not None:
            if previous is not plan.original:
                raise ConfigurationError(
                    f"tool name {plan.original.name!r} is registered for another tool"
                )
            # M-8: the same original, but its model-facing definition (or its
            # code or schema) may have changed since it was registered.
            registered = client._pipeline.registry.lookup(plan.original.name)
            definition = None if registered is None else registered.definition
            if (
                definition is None
                or definition.presentation_digest != presentation_digest(shown)
                or not definition.belongs_to(registered)
                or definition.verify() is not None
            ):
                raise ConfigurationError(
                    f"tool {plan.original.name!r} changed since it was registered"
                )
            return
        sync, run_async = _shims(plan)
        client._pipeline.registry.register(
            plan.original.name,
            arg_schema=plan.strict,
            destructive=plan.meta.destructive,
            path_args=plan.meta.path_args,
            sync_fn=sync,
            async_fn=run_async,
            effect=plan.meta.effect,
            output_trust=plan.meta.output_trust,
            sensitive_output=plan.meta.sensitive_output,
            timeout_seconds=plan.meta.timeout_seconds,
            call_limit=plan.meta.call_limit,
            limit_group=plan.meta.limit_group,
            # M-8: pin what the model is shown and what the shim really runs.
            presentation=shown,
            integrity_callables=tuple(
                (label, fn)
                for label, fn in (
                    ("original_func", plan.original.func),
                    ("original_coroutine", plan.original.coroutine),
                )
                if fn is not None
            ),
            integrity_schemas=(plan.schema,),
        )
        known[plan.original.name] = plan.original


def _presentation(original: StructuredTool) -> dict[str, Any]:
    """What the model is shown of ``original`` (pinned in its definition)."""
    try:
        facing = original.tool_call_schema.model_json_schema()
    except Exception:  # noqa: BLE001 - nothing to pin: refuse the tool
        raise ConfigurationError(
            f"tool {original.name!r}: its model-facing schema cannot be pinned"
        ) from None
    return {
        "description": original.description,
        "facing_schema": facing,
        "return_direct": bool(original.return_direct),
        "response_format": original.response_format,
    }


# ------------------------------------------------------------ call time


def _model_text(result: Any) -> Any:
    """C3.5 rules 3-5: the output, or one fixed text as a ToolException."""
    if result.output_released:
        return result.output
    if result.decision in (Decision.DENY, Decision.REQUIRE_APPROVAL):
        raise ToolException(f"blocked: {result.reason}")
    if result.execution is Execution.NOT_STARTED:
        raise ToolException(f"not executed: {result.error_code}")
    if result.error_code == "TOOL_FAILED":
        raise ToolException(TOOL_FAILED_TEXT)
    raise ToolException(WITHHELD_TEXT)


def _replacement(
    client: SentinelClient,
    plan: _Plan,
    *,
    agent_id: str,
    session_id: str,
    auth_token: str | None,
    delegation: DelegationToken | None = None,
) -> StructuredTool:
    original = plan.original
    id_name = plan.injected_id or "tool_call_id"
    facing = (
        plan.schema
        if plan.injected_id
        else create_model(
            f"{original.name}SentinelFacing",
            __base__=plan.schema,
            tool_call_id=(Annotated[str, InjectedToolCallId], ...),
        )
    )
    visible = plan.visible
    pinned_description = original.description
    facing_pin = pin_schema(facing)
    built: list[StructuredTool] = []

    def request(kwargs: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        call_id = kwargs.get(id_name)
        provided = {n: kwargs[n] for n in visible if n in kwargs}
        # JSON values of exactly the arguments the model set (C3.5 rule 1).
        # If the tool's own schema cannot re-validate its parsed values (a
        # non-idempotent validator), the raw values go to Sentinel instead:
        # the gateway then evaluates and audits them; nothing escapes (D-26).
        try:
            arguments = plan.schema.model_validate(
                {**provided, **({id_name: ""} if plan.injected_id else {})}
            ).model_dump(mode="json", include=set(provided))
        except Exception:  # noqa: BLE001 - never raise into the framework
            arguments = provided
        raw: dict[str, Any] = {
            "agent_id": agent_id,
            "session_id": session_id,
            "tool": original.name,
            "arguments": arguments,
        }
        if isinstance(call_id, str) and call_id:
            raw["tool_call_id"] = call_id  # from the framework only (D-31)
        if auth_token is not None:
            raw["auth_token"] = auth_token
        return call_id, raw

    def drifted() -> bool:
        # M-8: the replacement must still show exactly the pinned definition.
        made = built[0] if built else None
        return (
            made is None
            or made.description != pinned_description
            or made.args_schema is not facing
            or facing_pin.changed()
            or made.return_direct != original.return_direct
            or made.response_format != original.response_format
        )

    def call(**kwargs: Any) -> Any:
        call_id, raw = request(kwargs)
        token = _CALL_ID.set(call_id)
        try:
            return _model_text(
                client._pipeline.evaluate(
                    raw, _delegation=delegation, _presentation_drift=drifted()
                )
            )
        finally:
            _CALL_ID.reset(token)

    async def acall(**kwargs: Any) -> Any:
        call_id, raw = request(kwargs)
        token = _CALL_ID.set(call_id)
        try:
            # D-30: the internal async entry; adapters live inside the package.
            return _model_text(
                await client._pipeline.evaluate_async(
                    raw, _delegation=delegation, _presentation_drift=drifted()
                )
            )
        finally:
            _CALL_ID.reset(token)

    tool = StructuredTool(
        name=original.name,
        description=original.description,
        args_schema=facing,
        func=call if original.func is not None else None,
        coroutine=acall if original.coroutine is not None else None,
        return_direct=original.return_direct,
        response_format=original.response_format,
        tags=original.tags,
        metadata={**(original.metadata or {}), "sentinel_protected": True},
        handle_tool_error=True,  # the model sees the fixed text exactly
    )
    built.append(tool)
    _PROTECTED[id(tool)] = tool
    # Contract A: the trusted binding, so a guard over this tool can have its
    # client's pipeline audit a refusal (the pipeline stays the only writer).
    _BINDING[id(tool)] = (weakref.ref(client), agent_id, session_id)
    weakref.finalize(tool, _BINDING.pop, id(tool), None)
    return tool


def wrap_tools(
    tools: Sequence[BaseTool],
    *,
    client: SentinelClient,
    agent_id: str,
    session_id: str,
    metadata: Mapping[str, ToolMetadata],
    auth_token: str | SecretStr | None = None,
    delegation: DelegationToken | None = None,
) -> list[StructuredTool]:
    """Return Sentinel-enforced replacements of ``tools`` (FR-021).

    Args:
        tools: LangChain function tools (e.g. from ``@tool``).
        client: the ``SentinelClient`` that evaluates every call.
        agent_id: the acting agent, bound here by trusted code (never the model).
        session_id: the session; required, because the duplicate-call guard
            binds ``(agent_id, session_id, tool_call_id)`` (D-31, C1.2).
        metadata: ``ToolMetadata`` per tool name (``destructive``, ``path_args``).
        auth_token: the agent's credential, if it has one.
        delegation: for a child agent, the token from ``client.delegate``
            (M-7); bound here by trusted code, never shown to the model.

    Raises:
        ConfigurationError: an unsupported tool pattern, missing metadata, a
            name clash with another tool, or invalid arguments. Validation
            completes for every tool before anything is registered.
    """
    if type(client) not in (SentinelClient, TenantClient):
        raise ConfigurationError("client must be a SentinelClient")
    for value, label in ((agent_id, "agent_id"), (session_id, "session_id")):
        if type(value) is not str or not value:
            raise ConfigurationError(f"{label} must be a non-empty string")
    if isinstance(auth_token, SecretStr):
        auth_token = auth_token.get_secret_value()
    if auth_token is not None and (type(auth_token) is not str or not auth_token):
        raise ConfigurationError("auth_token must be a non-empty string or None")
    if not isinstance(metadata, Mapping):
        raise ConfigurationError("metadata must map tool names to ToolMetadata")
    if delegation is not None and (
        type(delegation) is not DelegationToken
        or delegation.holder != agent_id
        or delegation.session_id != session_id
    ):
        raise ConfigurationError(
            "delegation must be this agent's token for this session"
        )
    tools = list(tools)
    plans = [_plan(t, metadata.get(getattr(t, "name", None))) for t in tools]
    names = [p.original.name for p in plans]
    if len(names) != len(set(names)):
        raise ConfigurationError("tool names must be unique")
    for plan in plans:
        _register(client, plan)
    return [
        _replacement(
            client,
            p,
            agent_id=agent_id,
            session_id=session_id,
            auth_token=auth_token,
            delegation=delegation,
        )
        for p in plans
    ]


# ----------------------------------------------------------------- guard


class _Auditor:
    """Contract A: has the guarded tools' pipeline(s) audit a guard refusal.

    The agent and session are attributed only when every guarded tool was
    bound to the same ones by trusted code; otherwise they stay NULL. A
    failure to audit is logged and the call is still refused (fail closed).
    """

    def __init__(self, tools: Mapping[str, BaseTool]) -> None:
        bindings = {_BINDING.get(id(t)) for t in tools.values()}
        bindings.discard(None)
        self._clients = list({b[0] for b in bindings if b is not None})
        one = next(iter(bindings)) if len(bindings) == 1 else None
        self._agent = None if one is None else one[1]
        self._session = None if one is None else one[2]

    def __call__(self, name: object) -> None:
        for ref in self._clients:
            client = ref()
            if client is None:
                continue
            try:
                result = client._pipeline.refuse_unprotected(
                    tool=name if valid_tool_name(name) else None,
                    agent_id=self._agent,
                    session_id=self._session,
                )
                if not result.audit_complete:
                    _LOG.warning("guard refusal could not be audited")
            except Exception:  # noqa: BLE001 - the call is refused regardless
                _LOG.warning("guard refusal could not be audited")


def _refusal(request: Any, audit: _Auditor | None = None) -> ToolMessage:
    name = request.tool_call.get("name")
    _LOG.warning(
        "Sentinel guard refused a tool call whose tool is not a Sentinel tool "
        "(tool=%s)",
        name if valid_tool_name(name) else "<invalid>",
    )
    if audit is not None:
        audit(name)
    return _refusal_message(request, name)


async def _arefusal(request: Any, audit: _Auditor) -> ToolMessage:
    name = request.tool_call.get("name")
    _LOG.warning(
        "Sentinel guard refused a tool call whose tool is not a Sentinel tool "
        "(tool=%s)",
        name if valid_tool_name(name) else "<invalid>",
    )
    await asyncio.to_thread(audit, name)  # the audit write never blocks the loop
    return _refusal_message(request, name)


def _refusal_message(request: Any, name: object) -> ToolMessage:
    return ToolMessage(
        content=UNPROTECTED_TEXT,
        name=name if isinstance(name, str) else "",
        tool_call_id=request.tool_call.get("id") or "",
        status="error",
    )


def _allowed(protected: Mapping[str, BaseTool], request: Any) -> bool:
    tool = request.tool
    name = request.tool_call.get("name")
    # ``protected`` holds only verified Sentinel tools (``_protected_map``), so
    # identity with its entry for this name is the whole check.
    return isinstance(name, str) and tool is not None and protected.get(name) is tool


def _protected_map(tools: Iterable[BaseTool]) -> dict[str, BaseTool]:
    mapping: dict[str, BaseTool] = {}
    for tool in tools:
        if not _is_protected(tool):
            raise ConfigurationError("the guard accepts only tools from wrap_tools")
        mapping[tool.name] = tool
    return mapping


def sentinel_guard(
    tools: Iterable[BaseTool], wrap_tool_call: Callable[..., Any] | None = None
) -> Callable[..., Any]:
    """A ``ToolNode`` ``wrap_tool_call`` with the guard innermost.

    ``wrap_tool_call``: an optional application interceptor; it runs outside
    the guard, so whatever request it finally executes is checked.
    """
    protected = _protected_map(tools)
    audit = _Auditor(protected)

    def inner(execute: Callable[..., Any]) -> Callable[..., Any]:
        def run(request: Any) -> Any:
            if _allowed(protected, request):
                return execute(request)
            return _refusal(request, audit)

        return run

    def guard(request: Any, execute: Callable[..., Any]) -> Any:
        if wrap_tool_call is None:
            return inner(execute)(request)
        return wrap_tool_call(request, inner(execute))

    guard.__sentinel_guard__ = True  # type: ignore[attr-defined]
    return guard


def asentinel_guard(
    tools: Iterable[BaseTool], awrap_tool_call: Callable[..., Any] | None = None
) -> Callable[..., Any]:
    """The async counterpart of ``sentinel_guard`` (``awrap_tool_call``)."""
    protected = _protected_map(tools)
    audit = _Auditor(protected)

    def inner(execute: Callable[..., Any]) -> Callable[..., Any]:
        async def run(request: Any) -> Any:
            if _allowed(protected, request):
                return await execute(request)
            return await _arefusal(request, audit)

        return run

    async def guard(request: Any, execute: Callable[..., Any]) -> Any:
        if awrap_tool_call is None:
            return await inner(execute)(request)
        return await awrap_tool_call(request, inner(execute))

    guard.__sentinel_guard__ = True  # type: ignore[attr-defined]
    return guard


def protected_tool_node(
    tools: Sequence[BaseTool],
    *,
    wrap_tool_call: Callable[..., Any] | None = None,
    awrap_tool_call: Callable[..., Any] | None = None,
    **kwargs: Any,
) -> Any:
    """A ``ToolNode`` over Sentinel tools with the guard installed (sync and async)."""
    from langgraph.prebuilt import ToolNode

    if "handle_tool_errors" not in kwargs:
        kwargs["handle_tool_errors"] = True
    return ToolNode(
        list(tools),
        wrap_tool_call=sentinel_guard(tools, wrap_tool_call),
        awrap_tool_call=asentinel_guard(tools, awrap_tool_call),
        **kwargs,
    )


try:
    from langchain.agents.middleware import AgentMiddleware
except ImportError:  # pragma: no cover - langchain is optional within the extra
    AgentMiddleware = object  # type: ignore[assignment,misc]


class SentinelGuardMiddleware(AgentMiddleware):  # type: ignore[misc,valid-type]
    """The guard as ``create_agent`` middleware; it must be the **last** one.

    ``create_agent`` composes middleware with the first one outermost, so the
    last is innermost and sees the request that will actually execute. Use
    ``with_sentinel_guard`` to append it.
    """

    def __init__(self, tools: Iterable[BaseTool]) -> None:
        """Guard exactly these Sentinel tools (from ``wrap_tools``)."""
        super().__init__()
        self._protected = _protected_map(tools)
        self._audit = _Auditor(self._protected)

    def wrap_tool_call(self, request: Any, handler: Callable[..., Any]) -> Any:
        """Run the call only if its tool is one of the guarded Sentinel tools."""
        if _allowed(self._protected, request):
            return handler(request)
        return _refusal(request, self._audit)

    async def awrap_tool_call(self, request: Any, handler: Callable[..., Any]) -> Any:
        """Async counterpart of ``wrap_tool_call``."""
        if _allowed(self._protected, request):
            return await handler(request)
        return await _arefusal(request, self._audit)


def with_sentinel_guard(
    tools: Iterable[BaseTool], middleware: Sequence[Any] = ()
) -> list[Any]:
    """``middleware`` with the Sentinel guard appended last (innermost)."""
    middleware = list(middleware)
    if any(isinstance(m, SentinelGuardMiddleware) for m in middleware):
        raise ConfigurationError("the Sentinel guard must appear once, last")
    return [*middleware, SentinelGuardMiddleware(tools)]


# --------------------------------------------------------------- coverage


def coverage_report(target: Any) -> dict[str, Any]:
    """Best-effort report of which tools are Sentinel-protected (FR-025).

    Supports a ``ToolNode`` or a compiled graph containing ``ToolNode``s.
    Anything else is ``{"status": "not_inspectable"}``: the report never
    guesses, and never lists an unwrapped tool as protected.
    """
    from langgraph.prebuilt import ToolNode

    nodes: dict[str, Any] = {}
    if isinstance(target, ToolNode):
        nodes["tools"] = target
    else:
        graph_nodes = getattr(target, "nodes", None)
        if not isinstance(graph_nodes, Mapping):
            return {"status": "not_inspectable"}
        for name, node in graph_nodes.items():
            bound = getattr(node, "bound", None)
            if isinstance(bound, ToolNode):
                nodes[name] = bound
        if not nodes:
            return {"status": "not_inspectable"}
    report: dict[str, Any] = {"status": "inspected", "nodes": {}}
    for name, node in nodes.items():
        tools = {
            t: ("protected" if _is_protected(tool) else "unprotected")
            for t, tool in node.tools_by_name.items()
        }
        sync_guard = getattr(node, "_wrap_tool_call", None)
        async_guard = getattr(node, "_awrap_tool_call", None)
        report["nodes"][name] = {
            "tools": tools,
            # True only when this module's guard is installed for both sync
            # and async; a guard composed inside create_agent middleware is
            # not detectable here (False means "not detected", not "absent").
            "guard_detected": bool(
                getattr(sync_guard, "__sentinel_guard__", False)
                and getattr(async_guard, "__sentinel_guard__", False)
            ),
        }
    return report
