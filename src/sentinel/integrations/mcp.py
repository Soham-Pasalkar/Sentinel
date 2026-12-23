"""Protocol-agnostic MCP integration core (M-8; Decision B items 4 and 5).

No MCP library is imported. The application supplies an ``MCPSession``: an
object with ``list_tools()`` and ``call_tool(name, arguments)`` over whatever
transport it uses. Sentinel pins what the **operator reviewed** and refuses
anything else.

Trust model:

* **Operator pins** (``MCPToolPin``): for each remote tool, the digest of the
  reviewed descriptor (name, description, input schema, annotations; see
  ``descriptor_digest``), and the authority the operator grants: effect,
  output trust, sensitivity, destructiveness, limits. Server annotations
  ("hints") can only **tighten** this (``destructiveHint`` makes a tool
  destructive; ``openWorldHint`` makes its effect external); they never
  widen it. Output is untrusted unless the operator says otherwise.
* **Server identity** (``MCPServerIdentity``) is what the application tells
  Sentinel (transport, endpoint, expected version, TLS fingerprint). Sentinel
  pins and compares it (the version the session reports must match); it
  cannot authenticate the server itself: that needs a trusted transport.
* **Discovery** must list every pinned tool exactly once with the pinned
  digest; a missing, duplicated or changed tool, a version or dialect
  mismatch refuses the whole binding (nothing is registered).
* **Strict mode (default)** re-lists the server's tools immediately before
  every entry (the proxy's pre-entry check) and refuses on any difference
  (``TOOL_DEFINITION_CHANGED``). ``notify_list_changed()`` marks the binding
  untrusted at once and for good; build a new client to re-pin.
* **Cached mode** re-lists at most every ``cache_seconds``. It is weaker
  (a change inside the window is not seen) and is never the default.

**The remaining race.** A re-listing is not atomic with the call: a server
can change a tool after it was listed and before it runs the call, and a
malicious server can simply behave differently under an unchanged
definition. Where the session offers conditional invocation
(``call_tool_if_unchanged(name, arguments, expected_digest)``, which the
server must refuse when its current definition has another digest), the
adapter uses it, moving the check to the server. Otherwise the race remains,
narrowed but not eliminated by strict re-listing.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, create_model

from sentinel.action import ActionEncodingError, canonical_json
from sentinel.audit_shape import valid_tool_name
from sentinel.client import SentinelClient, TenantClient
from sentinel.definition import dialect
from sentinel.exceptions import ConfigurationError

__all__ = [
    "MCPBinding",
    "MCPServerIdentity",
    "MCPSession",
    "MCPToolDescriptor",
    "MCPToolPin",
    "descriptor_digest",
]


class MCPSession(Protocol):
    """What the application supplies (any transport)."""

    def list_tools(self) -> Iterable[Any]:
        """The server's current tool descriptors."""

    def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Call one tool."""


@dataclass(frozen=True, slots=True)
class MCPServerIdentity:
    """The server as the application configured it (pinned, not proven)."""

    label: str  # [A-Za-z0-9]{1,16}: used in Sentinel tool names
    transport: str
    endpoint: str
    version: str | None = None
    tls_fingerprint: str | None = None
    instructions: str | None = None  # inspected (advisory), never trusted

    def pin(self) -> dict[str, Any]:
        """The identity fields pinned in each tool's origin."""
        return {
            "label": self.label,
            "transport": self.transport,
            "endpoint": self.endpoint,
            "version": self.version,
            "tls_fingerprint": self.tls_fingerprint,
        }


@dataclass(frozen=True, slots=True)
class MCPToolDescriptor:
    """One tool as a server lists it (normalised)."""

    name: str
    description: str | None
    input_schema: dict[str, Any]
    annotations: dict[str, Any] | None = None

    @classmethod
    def of(cls, item: Any) -> MCPToolDescriptor:
        """From a mapping or an object with ``name``/``description``/``inputSchema``."""
        get = (
            item.get
            if isinstance(item, Mapping)
            else lambda k, d=None: getattr(item, k, d)
        )
        schema = get("inputSchema", None) or get("input_schema", None)
        annotations = get("annotations", None)
        if annotations is not None and not isinstance(annotations, Mapping):
            annotations = {
                k: v for k, v in vars(annotations).items() if not k.startswith("_")
            }
        name, description = get("name"), get("description", None)
        if type(name) is not str or not isinstance(schema, Mapping):
            raise ConfigurationError("malformed MCP tool descriptor")
        if description is not None and type(description) is not str:
            raise ConfigurationError("malformed MCP tool descriptor")
        return cls(
            name,
            description,
            dict(schema),
            None if annotations is None else dict(annotations),
        )


def descriptor_digest(descriptor: MCPToolDescriptor) -> str:
    """The digest an operator reviews and pins (``mcp1:`` + SHA-256)."""
    try:
        text = canonical_json(
            {
                "name": descriptor.name,
                "description": descriptor.description,
                "input_schema": descriptor.input_schema,
                "annotations": descriptor.annotations,
            }
        )
    except ActionEncodingError:
        raise ConfigurationError("the MCP descriptor is not plain JSON") from None
    return "mcp1:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class MCPToolPin:
    """The operator's review of one remote tool, and the authority granted."""

    remote_name: str
    expected_digest: str
    effect: str = "external"
    output_trust: str = "untrusted"
    sensitive_output: bool = False
    destructive: bool = False
    sentinel_name: str | None = None
    timeout_seconds: float | None = None
    call_limit: int | None = None
    #: The schema dialect the pin was made under (persisted pins, item 8).
    dialect: str = field(default_factory=dialect)


# ------------------------------------------------------------ JSON schema


_SCALARS: dict[str, Any] = {
    "string": str,
    "integer": int,
    "number": float,
    "boolean": bool,
}
_CONSTRAINTS = {
    "maxLength": "max_length",
    "minLength": "min_length",
    "pattern": "pattern",
    "minimum": "ge",
    "maximum": "le",
}
_INFORMATIONAL = {"description", "title", "default", "examples"}


def _field_type(prop: Mapping[str, Any], depth: int) -> Any:
    if depth > 8:
        raise ConfigurationError("the MCP input schema nests too deeply")
    unknown = set(prop) - set(_CONSTRAINTS) - _INFORMATIONAL - {"type", "enum", "items"}
    if unknown:
        raise ConfigurationError("the MCP input schema uses unsupported keywords")
    if "enum" in prop:
        values = prop["enum"]
        if (
            not isinstance(values, list)
            or not values
            or not all(type(v) in (str, int) for v in values)
        ):
            raise ConfigurationError("unsupported MCP enum")
        return Literal[tuple(values)]  # type: ignore[valid-type]
    kind = prop.get("type")
    for keyword in set(prop) & set(_CONSTRAINTS):
        # A constraint applies only to its JSON type, with a value of the
        # right type; anything else is ambiguous and refused (M-8 review).
        value = prop[keyword]
        if keyword == "pattern":
            ok = kind == "string" and type(value) is str
        elif keyword in ("maxLength", "minLength"):
            ok = kind == "string" and type(value) is int and value >= 0
        else:
            ok = kind in ("integer", "number") and type(value) in (int, float)
        if not ok:
            raise ConfigurationError("unsupported MCP schema constraint")
    if kind in _SCALARS:
        return _SCALARS[kind]
    if kind == "array" and isinstance(prop.get("items"), Mapping):
        return list[_field_type(prop["items"], depth + 1)]  # type: ignore[misc]
    if kind == "object":
        return dict[str, Any]
    raise ConfigurationError("the MCP input schema has an unsupported type")


def _model(name: str, schema: Mapping[str, Any]) -> type[BaseModel]:
    """A strict Pydantic model for an MCP input schema (a refusal if ambiguous)."""
    if schema.get("type") != "object":
        raise ConfigurationError("an MCP input schema must be an object")
    allowed = {
        "type",
        "properties",
        "required",
        "additionalProperties",
        "title",
        "description",
    }
    if set(schema) - allowed:
        raise ConfigurationError("the MCP input schema uses unsupported keywords")
    # Extra arguments are always refused (stricter than any server setting).
    properties = schema.get("properties", {})
    required = set(schema.get("required", []))
    if not isinstance(properties, Mapping) or not required <= set(properties):
        raise ConfigurationError("malformed MCP input schema")
    fields: dict[str, Any] = {}
    for key, prop in properties.items():
        if not isinstance(prop, Mapping) or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]{0,63}", key
        ):
            raise ConfigurationError("unsupported MCP argument name")
        constraints = {_CONSTRAINTS[k]: v for k, v in prop.items() if k in _CONSTRAINTS}
        annotation = _field_type(prop, 0)
        if key in required:
            fields[key] = (annotation, Field(..., **constraints))
        else:
            fields[key] = (annotation | None, Field(None, **constraints))
    try:
        return create_model(
            f"{name}MCPArgs", __config__=ConfigDict(extra="forbid"), **fields
        )
    except Exception:  # noqa: BLE001 - e.g. a constraint on the wrong type
        raise ConfigurationError("the MCP input schema cannot be modelled") from None


# ------------------------------------------------------------ binding


class MCPBinding:
    """Pins one MCP server's tools into a ``SentinelClient``.

    Raises ``ConfigurationError`` at construction if discovery does not match
    the pins exactly; nothing is registered then.
    """

    def __init__(
        self,
        client: SentinelClient,
        session: Any,
        server: MCPServerIdentity,
        pins: Sequence[MCPToolPin],
        *,
        mode: Literal["strict", "cached"] = "strict",
        cache_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Discover, verify every pin, then register the tools."""
        if type(client) not in (SentinelClient, TenantClient):
            raise ConfigurationError("client must be a SentinelClient")
        if not callable(getattr(session, "list_tools", None)) or not callable(
            getattr(session, "call_tool", None)
        ):
            raise ConfigurationError("session must provide list_tools and call_tool")
        if not re.fullmatch(r"[A-Za-z0-9]{1,16}", server.label or ""):
            raise ConfigurationError("server label must match [A-Za-z0-9]{1,16}")
        if mode not in ("strict", "cached") or not cache_seconds > 0:
            raise ConfigurationError("invalid MCP verification mode")
        self._session = session
        self._server = server
        self._mode = mode
        self._cache = cache_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._trusted = True
        self._verified_at: float | None = None
        self._pins = {p.remote_name: p for p in pins}
        if len(self._pins) != len(pins) or not pins:
            raise ConfigurationError("pins must name distinct remote tools")
        listed = self._listing()  # raises on any mismatch
        self.names: dict[str, str] = {}
        plans = []
        for remote, pin in self._pins.items():
            if pin.dialect != dialect():
                raise ConfigurationError("a pin was made under another schema dialect")
            name = pin.sentinel_name or f"mcp__{server.label}__{remote}"
            if not valid_tool_name(name):
                raise ConfigurationError(
                    f"remote tool {remote!r} needs a sentinel_name"
                )
            plans.append(
                (
                    remote,
                    pin,
                    name,
                    listed[remote],
                    _model(name, listed[remote].input_schema),
                )
            )
        for remote, pin, name, descriptor, model in plans:
            self._register(client, remote, pin, name, descriptor, model)
            self.names[remote] = name
        self._verified_at = self._clock()

    # ---------------------------------------------------------- verification

    def _version_ok(self) -> bool:
        reported = getattr(self._session, "server_version", None)
        if self._server.version is None:
            return True
        if not callable(reported):
            return False
        return reported() == self._server.version

    def _listing(self) -> dict[str, MCPToolDescriptor]:
        """The current listing, verified against every pin (or raise)."""
        if not self._version_ok():
            raise ConfigurationError("the MCP server version does not match its pin")
        found: dict[str, list[MCPToolDescriptor]] = {}
        for item in self._session.list_tools():
            descriptor = MCPToolDescriptor.of(item)
            found.setdefault(descriptor.name, []).append(descriptor)
        verified: dict[str, MCPToolDescriptor] = {}
        for remote, pin in self._pins.items():
            matches = found.get(remote, [])
            if len(matches) != 1:
                raise ConfigurationError(
                    f"remote tool {remote!r} is missing or ambiguous"
                )
            if descriptor_digest(matches[0]) != pin.expected_digest:
                raise ConfigurationError(
                    f"remote tool {remote!r} does not match its pin"
                )
            verified[remote] = matches[0]
        return verified

    def _still_pinned(self) -> bool:
        """The pre-entry check: re-list (strict) or trust a fresh check (cached)."""
        with self._lock:
            if not self._trusted:
                return False
            if (
                self._mode == "cached"
                and self._verified_at is not None
                and self._clock() - self._verified_at < self._cache
            ):
                return True
        try:
            self._listing()
        except Exception:  # noqa: BLE001 - any failure is a mismatch
            return False
        with self._lock:
            if not self._trusted:
                return False
            self._verified_at = self._clock()
            return True

    def notify_list_changed(self) -> None:
        """The server says its tool list changed: untrusted from now on."""
        with self._lock:
            self._trusted = False

    @property
    def trusted(self) -> bool:
        """Whether the binding is still trusted (no change notification)."""
        with self._lock:
            return self._trusted

    # ---------------------------------------------------------- registration

    def _register(
        self,
        client: SentinelClient,
        remote: str,
        pin: MCPToolPin,
        name: str,
        descriptor: MCPToolDescriptor,
        model: type[BaseModel],
    ) -> None:
        hints = descriptor.annotations or {}
        destructive = pin.destructive or hints.get("destructiveHint") is True
        effect = pin.effect
        if hints.get("openWorldHint") is True and effect in ("none", "internal"):
            effect = "external"  # a hint may tighten, never widen
        session = self._session
        conditional = getattr(session, "call_tool_if_unchanged", None)
        expected = pin.expected_digest

        def call(**arguments: Any) -> Any:
            values = {k: v for k, v in arguments.items() if v is not None}
            if callable(conditional):
                return conditional(remote, values, expected)
            return session.call_tool(remote, values)

        client._pipeline.registry.register(
            name,
            arg_schema=model,
            destructive=destructive,
            sync_fn=call,
            effect=effect,
            output_trust=pin.output_trust,
            sensitive_output=pin.sensitive_output,
            timeout_seconds=pin.timeout_seconds,
            call_limit=pin.call_limit,
            presentation={
                "description": descriptor.description,
                "facing_schema": descriptor.input_schema,
            },
            origin={
                "kind": "mcp",
                "server": self._server.pin(),
                "remote_name": remote,
                "pin": expected,
            },
            remote_verifier=self._still_pinned,
            remote_state=lambda: self.trusted,
            texts=tuple(t for t in (self._server.instructions,) if t),
        )
