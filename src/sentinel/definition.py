"""Tool-definition integrity (M-8; Decision B, owner-approved 2026-11-19).

Every registration gets an immutable **definition snapshot**:

* a versioned **digest** (``td1:`` + SHA-256 of ``canonical_json``) over
  three components: **authority** (everything that affects authorization or
  execution: name, Pydantic JSON schema in validation mode with the Pydantic
  major.minor dialect, ``destructive``, sorted ``path_args``, the effect and
  the classifier's ``module:qualname``, output trust, sensitivity, time limit
  and call limits), **presentation** (what a model is shown: description,
  model-facing schema, ``return_direct``, ``response_format``) and
  **origin** (in-process, or an MCP server identity and remote name).
  Strings are hashed exactly as given; every key is always present (``null``
  for absent); a definition that cannot be expressed this way is refused.
* **in-process integrity pins** for what cannot be hashed portably: the
  validation representation and the callables. They are re-checked in O(1)
  at evaluation, at the claim and immediately before the tool is entered.

Callable pins (``pin_callable``), per form:

* **functions** (sync or async): the function object, ``__code__``,
  ``__defaults__`` (the tuple and each element's identity), ``__kwdefaults__``
  (a copy, compared key by key by identity) and each closure cell's current
  object (identity);
* **bound methods**: ``__func__`` as a function and ``__self__`` (identity);
* **``functools.partial``**: ``func`` recursively, ``args`` and ``keywords``
  (identity);
* **callable instances**: the instance and its class (identity) and the
  class's ``__call__`` as a function;
* anything else (built-ins, C extensions): **identity only**, recorded as a
  limitation of the definition.

The trust boundary: objects *reachable* from a callable (module globals, the
state of a bound or callable instance, the contents of a mutable default or
closure object) are application state and are not pinned. Rebinding them is
detected only where it shows in the pins above. Nothing here protects against
code in the same process that sets out to defeat it (AT6).

Schema pins (``pin_schema``): the class, ``__pydantic_validator__``,
``__pydantic_core_schema__``, ``__pydantic_serializer__``, the resolution of
``model_validate`` (an override on the class is a change), and every
validator function reachable from the schema (``__pydantic_decorators__`` of
the class and of nested models, and ``Annotated`` validator functions in field
metadata), pinned as callables. In-place edits of ``model_fields`` metadata do
not change validation until a rebuild, which replaces the validator.

This module is internal.
"""

from __future__ import annotations

import functools
import hashlib
import inspect
import types
import typing
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

import pydantic
from pydantic import BaseModel

from sentinel.action import ActionEncodingError, canonical_json

__all__ = [
    "DEFINITION_VERSION",
    "DefinitionError",
    "ToolDefinition",
    "build_definition",
    "dialect",
    "pin_callable",
    "pin_schema",
]

DEFINITION_VERSION = "sentinel.tooldef/1"
_PREFIX = "td1:"
_MAX_PIN_DEPTH = 8


def dialect() -> str:
    """The schema dialect a digest depends on: the Pydantic major.minor."""
    major, minor, *_ = pydantic.VERSION.split(".")
    return f"pydantic-{major}.{minor}"


class DefinitionError(Exception):
    """A definition that cannot be fingerprinted or pinned (fixed reason)."""


def _sha(value: Any) -> str:
    try:
        text = canonical_json(value)
    except ActionEncodingError:
        raise DefinitionError("the definition is not plain JSON data") from None
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ------------------------------------------------------------ callable pins


@dataclass(frozen=True, slots=True)
class CallablePin:
    """What was pinned of one callable; ``changed()`` re-checks it."""

    kind: str
    target: Any = field(repr=False)
    parts: tuple[Any, ...] = field(repr=False)
    nested: tuple[CallablePin, ...] = ()

    def changed(self) -> bool:
        return _snapshot(self.kind, self.target) != self.parts or any(
            p.changed() for p in self.nested
        )


def _ids(values: Iterable[Any]) -> tuple[int, ...]:
    return tuple(id(v) for v in values)


def _snapshot(kind: str, target: Any) -> tuple[Any, ...]:
    """Identity facts of ``target`` (compared, never serialised)."""
    if kind == "function":
        defaults = target.__defaults__
        kwdefaults = target.__kwdefaults__
        closure = target.__closure__ or ()
        cells: list[Any] = []
        for cell in closure:
            try:
                cells.append(id(cell.cell_contents))
            except ValueError:  # an empty cell
                cells.append(None)
        return (
            id(target.__code__),
            id(defaults),
            None if defaults is None else _ids(defaults),
            id(kwdefaults),
            None
            if kwdefaults is None
            else tuple(sorted((k, id(v)) for k, v in kwdefaults.items())),
            _ids(closure),
            tuple(cells),
        )
    if kind == "method":
        return (id(target.__func__), id(target.__self__))
    if kind == "partial":
        keywords = target.keywords
        return (
            id(target.func),
            id(target.args),
            _ids(target.args),
            tuple(sorted((k, id(v)) for k, v in keywords.items())),
        )
    if kind == "instance":
        return (id(type(target)), id(inspect.getattr_static(type(target), "__call__")))
    return (id(target),)


def pin_callable(target: Any, *, _depth: int = 0) -> CallablePin:
    """Pin ``target`` as described in the module docstring."""
    if _depth > _MAX_PIN_DEPTH:
        raise DefinitionError("the callable nests too deeply to pin")
    if isinstance(target, types.FunctionType):
        kind, nested = "function", ()
    elif isinstance(target, types.MethodType):
        kind = "method"
        nested = (pin_callable(target.__func__, _depth=_depth + 1),)
    elif isinstance(target, functools.partial):
        kind = "partial"
        nested = (pin_callable(target.func, _depth=_depth + 1),)
    elif callable(target) and isinstance(
        inspect.getattr_static(type(target), "__call__", None), types.FunctionType
    ):
        kind = "instance"
        call = inspect.getattr_static(type(target), "__call__")
        nested = (pin_callable(call, _depth=_depth + 1),)
    elif callable(target):
        kind, nested = "opaque", ()
    else:
        raise DefinitionError("not a callable")
    return CallablePin(kind, target, _snapshot(kind, target), tuple(nested))


def _opaque(pin: CallablePin) -> bool:
    return pin.kind == "opaque" or any(_opaque(p) for p in pin.nested)


# ------------------------------------------------------------ schema pins


@dataclass(frozen=True, slots=True)
class SchemaPin:
    """The exact validation representation registered for one schema class."""

    cls: Any = field(repr=False)
    validator: Any = field(repr=False)
    core_schema: Any = field(repr=False)
    serializer: Any = field(repr=False)
    validate_impl: Any = field(repr=False)
    functions: tuple[CallablePin, ...] = ()
    nested: tuple[SchemaPin, ...] = ()

    def changed(self) -> bool:
        cls = self.cls
        return (
            cls.__dict__.get("__pydantic_validator__") is not self.validator
            or cls.__dict__.get("__pydantic_core_schema__") is not self.core_schema
            or cls.__dict__.get("__pydantic_serializer__") is not self.serializer
            or _validate_impl(cls) is not self.validate_impl
            or any(p.changed() for p in self.functions)
            or any(n.changed() for n in self.nested)
        )


def _validate_impl(cls: Any) -> Any:
    bound = getattr(cls, "model_validate", None)
    return getattr(bound, "__func__", bound)


def _metadata_functions(metadata: Iterable[Any]) -> list[Any]:
    found = []
    for item in metadata:
        for name in ("func", "validator"):
            fn = getattr(item, name, None)
            if callable(fn):
                found.append(fn)
    return found


def _models_in(annotation: Any, depth: int) -> list[Any]:
    if depth > _MAX_PIN_DEPTH:
        raise DefinitionError("the schema nests too deeply to pin")
    found = []
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        found.append(annotation)
    for arg in typing.get_args(annotation):
        found.extend(_models_in(arg, depth + 1))
    return found


def pin_schema(
    cls: Any, *, _depth: int = 0, _seen: set[int] | None = None
) -> SchemaPin:
    """Pin the registered validation representation of ``cls`` (see above)."""
    if not (isinstance(cls, type) and issubclass(cls, BaseModel)):
        raise DefinitionError("arg_schema must be a Pydantic model class")
    seen = set() if _seen is None else _seen
    seen.add(id(cls))
    functions: list[Any] = []
    decorators = getattr(cls, "__pydantic_decorators__", None)
    if decorators is not None:
        for group in (
            decorators.validators,
            decorators.field_validators,
            decorators.root_validators,
            decorators.model_validators,
        ):
            for decorator in group.values():
                fn = decorator.func
                functions.append(getattr(fn, "__func__", fn))
    nested: list[SchemaPin] = []
    for info in cls.model_fields.values():
        functions.extend(_metadata_functions(info.metadata))
        for model in _models_in(info.annotation, 0):
            if id(model) not in seen and _depth < _MAX_PIN_DEPTH:
                nested.append(pin_schema(model, _depth=_depth + 1, _seen=seen))
    return SchemaPin(
        cls=cls,
        validator=cls.__dict__.get("__pydantic_validator__"),
        core_schema=cls.__dict__.get("__pydantic_core_schema__"),
        serializer=cls.__dict__.get("__pydantic_serializer__"),
        validate_impl=_validate_impl(cls),
        functions=tuple(pin_callable(f) for f in functions),
        nested=tuple(nested),
    )


# ------------------------------------------------------------ definition


@dataclass(frozen=True, slots=True)
class ToolDefinition:
    """One registration's immutable definition snapshot."""

    name: str
    digest: str
    authority_digest: str
    presentation_digest: str
    origin_kind: str
    dialect: str
    limitations: tuple[str, ...]
    findings: tuple[str, ...]  # advisory lint codes (M-8 stage 5)
    #: The exact spec object this snapshot describes (identity, M-8 item D).
    spec: Any = field(repr=False, default=None)
    schemas: tuple[SchemaPin, ...] = field(repr=False, default=())
    callables: tuple[tuple[str, CallablePin], ...] = field(repr=False, default=())
    #: An extra check run before entry (an MCP binding re-verifies remotely).
    remote_verifier: Callable[[], bool] | None = field(repr=False, default=None)
    #: A cheap check of the remote binding's trusted state (no network), run
    #: at evaluation (an MCP list-change notification makes it False).
    remote_state: Callable[[], bool] | None = field(repr=False, default=None)

    def verify(self) -> str | None:
        """The first component that no longer matches, or ``None``."""
        for pin in self.schemas:
            if pin.changed():
                return "schema"
        for label, pin in self.callables:
            if pin.changed():
                return label
        return None

    def belongs_to(self, tool: Any) -> bool:
        """Whether ``tool`` is exactly the registration this snapshot describes.

        Its spec and each entry point must be the very objects pinned here, so
        a registration rebuilt around another spec or callable never passes.
        """
        if tool is None or getattr(tool, "definition", None) is not self:
            return False
        if tool.spec is not self.spec:
            return False
        pinned = {label: pin.target for label, pin in self.callables}
        for attribute, label in (
            ("sync_fn", "sync_fn"),
            ("async_fn", "async_fn"),
            ("effect_fn", "effect_classifier"),
        ):
            if getattr(tool, attribute) is not pinned.get(label):
                return False
        return True

    def verify_remote(self) -> bool:
        """The remote check (strict MCP: a re-listing); True when there is none."""
        if self.remote_verifier is None:
            return True
        try:
            return self.remote_verifier() is True
        except Exception:  # noqa: BLE001 - an unverifiable definition fails
            return False

    def remote_trusted(self) -> bool:
        """The cached trusted state of a remote binding; True when local."""
        if self.remote_state is None:
            return True
        try:
            return self.remote_state() is True
        except Exception:  # noqa: BLE001 - unknown state is untrusted
            return False

    def summary(self) -> dict[str, Any]:
        """Safe metadata: digests and fixed names only (no definition text)."""
        return {
            "digest": self.digest,
            "authority_digest": self.authority_digest,
            "presentation_digest": self.presentation_digest,
            "version": DEFINITION_VERSION,
            "dialect": self.dialect,
            "origin": self.origin_kind,
            "limitations": list(self.limitations),
            "findings": list(self.findings),
        }


def presentation_digest(presentation: dict[str, Any] | None) -> str:
    """The presentation component digest, as ``build_definition`` computes it."""
    return _sha(
        {
            "description": None,
            "facing_schema": None,
            "return_direct": None,
            "response_format": None,
            **(presentation or {}),
        }
    )


def _qualname(fn: Any) -> str | None:
    if fn is None:
        return None
    module = getattr(fn, "__module__", None) or "?"
    name = getattr(fn, "__qualname__", None) or type(fn).__qualname__
    return f"{module}:{name}"


def build_definition(
    *,
    spec: Any,
    sync_fn: Any,
    async_fn: Any,
    effect_fn: Any,
    presentation: dict[str, Any] | None,
    origin: dict[str, Any] | None,
    extra_callables: Iterable[tuple[str, Any]] = (),
    extra_schemas: Iterable[Any] = (),
    findings: Iterable[str] = (),
    remote_verifier: Callable[[], bool] | None = None,
    remote_state: Callable[[], bool] | None = None,
) -> ToolDefinition:
    """Fingerprint and pin one registration; ``DefinitionError`` if impossible."""
    try:
        schema = spec.arg_schema.model_json_schema(mode="validation")
    except Exception:  # noqa: BLE001 - any failure means "cannot fingerprint"
        raise DefinitionError("the argument schema has no JSON schema") from None
    authority = {
        "name": spec.name,
        "schema": schema,
        "dialect": dialect(),
        "destructive": spec.destructive,
        "path_args": sorted(spec.path_args),
        "effect": spec.effect,
        "effect_classifier": _qualname(effect_fn),
        "output_trust": spec.output_trust,
        "sensitive_output": spec.sensitive_output,
        "timeout_seconds": spec.timeout_seconds,
        "call_limit": spec.call_limit,
        "limit_group": spec.limit_group,
    }
    shown = {
        "description": None,
        "facing_schema": None,
        "return_direct": None,
        "response_format": None,
        **(presentation or {}),
    }
    place = {"kind": "inprocess", "server": None, "remote_name": None, **(origin or {})}
    authority_digest = _sha(authority)
    presentation_digest = _sha(shown)
    digest = _sha(
        {
            "v": DEFINITION_VERSION,
            "authority": authority_digest,
            "presentation": presentation_digest,
            "origin": _sha(place),
        }
    )
    callables: list[tuple[str, CallablePin]] = []
    for label, fn in (
        ("sync_fn", sync_fn),
        ("async_fn", async_fn),
        ("effect_classifier", effect_fn),
        *extra_callables,
    ):
        if fn is not None:
            callables.append((label, pin_callable(fn)))
    schemas = [pin_schema(spec.arg_schema)]
    schemas.extend(pin_schema(s) for s in extra_schemas)
    limitations = sorted(
        {f"{label}:identity_only" for label, pin in callables if _opaque(pin)}
        | {
            "schema_validator:identity_only"
            for s in schemas
            for p in s.functions
            if _opaque(p)
        }
    )
    return ToolDefinition(
        name=spec.name,
        spec=spec,
        digest=_PREFIX + digest,
        authority_digest=authority_digest,
        presentation_digest=presentation_digest,
        origin_kind=place["kind"],
        dialect=dialect(),
        limitations=tuple(limitations),
        findings=tuple(sorted(set(findings))),
        schemas=tuple(schemas),
        callables=tuple(callables),
        remote_verifier=remote_verifier,
        remote_state=remote_state,
    )
