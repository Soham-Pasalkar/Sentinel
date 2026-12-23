"""Tenant context and tenant-scoped state: the M-11 stage 1 foundation.

Nothing here is wired into enforcement yet (stage 2 needs contract C and the
shared-backend decision). Existing single-tenant behaviour is unchanged.

**Tenant identity** is supplied by trusted application code, never by a
request or a model: the gateway refuses any top-level request key it does not
know (``tenant_id`` included) and argument schemas forbid extra keys, so a
tool call cannot name a tenant. A ``TenantContext`` is an immutable,
validated value; it carries no authority of its own, so trusted code binds it
when it creates a client, an adapter binding or a delegation (stage 2).

Four identities stay distinct: the **tenant** (whose security state), the
**agent** (who acts, authenticated by its credential within a tenant), the
**session** (the conversation an agent's labels and budgets belong to, within
a tenant) and the **delegation** (a capability one agent gave another, within
a tenant and a session). Identical agent or session ids in two tenants are
different principals.

**No global fallback.** ``current_tenant()`` raises when no tenant is bound;
every ``TenantScopedMap`` operation names exactly one tenant, and there is no
operation across tenants. Binding a different tenant inside a bound one is
refused (no silent substitution). Context variables follow ``asyncio`` tasks
and ``asyncio.to_thread``; a plain new thread starts with no tenant and fails
closed until trusted code binds one.

This module is internal.
"""

from __future__ import annotations

import contextvars
import os.path
import re
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar

from sentinel.action import canonical_json

__all__ = [
    "SINGLE_TENANT",
    "TenantCapacityError",
    "TenantContext",
    "TenantContextError",
    "TenantKey",
    "TenantScopedMap",
    "bound_tenant",
    "current_tenant",
    "tenant_audit_path",
]

#: Lowercase ASCII only: no case or Unicode folding can make two ids collide.
_TENANT_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
KEY_VERSION = "sentinel.tkey/1"


def tenant_audit_path(path: str, context: TenantContext) -> str:
    """The audit store of ``context`` beside ``path`` (contract C).

    The default tenant keeps ``path`` itself (no migration); another tenant
    gets ``<stem>.tenant-<id><suffix>`` in the same directory, and an
    in-memory store stays in memory.
    """
    if type(context) is not TenantContext:
        raise TenantContextError("a TenantContext is required")
    if context == SINGLE_TENANT or path == ":memory:":
        return path
    head, name = os.path.split(path)
    stem, suffix = os.path.splitext(name)
    return os.path.join(head, f"{stem}.tenant-{context.tenant_id}{suffix}")


class TenantContextError(ValueError):
    """A tenant context is missing, malformed or would be substituted."""


class TenantCapacityError(RuntimeError):
    """A tenant's own partition is full (other tenants are unaffected)."""


@dataclass(frozen=True, slots=True)
class TenantContext:
    """One tenant's identity: a validated, immutable value."""

    tenant_id: str

    def __post_init__(self) -> None:
        """Refuse anything but an exact ``str`` matching the tenant-id rule."""
        value = self.tenant_id
        if type(value) is not str or _TENANT_ID.fullmatch(value) is None:
            raise TenantContextError("invalid tenant id")

    def key(self, *parts: str | int) -> TenantKey:
        """A state key in this tenant's namespace."""
        return TenantKey(self.tenant_id, tuple(parts))


#: The tenant existing single-tenant deployments will be bound to (stage 2).
SINGLE_TENANT = TenantContext("default")


@dataclass(frozen=True, slots=True)
class TenantKey:
    """A tenant-qualified key: equality, hashing and encoding are exact."""

    tenant_id: str
    parts: tuple[str | int, ...] = field(default=())

    def __post_init__(self) -> None:
        """Validate the tenant and every part (``str`` or ``int`` only)."""
        TenantContext(self.tenant_id)
        if type(self.parts) is not tuple or not all(
            type(p) in (str, int) for p in self.parts
        ):
            raise TypeError("key parts must be str or int")

    def encode(self) -> str:
        """Deterministic text form (for SQL keys, hashing or logs)."""
        return canonical_json([KEY_VERSION, self.tenant_id, list(self.parts)])


_CURRENT: contextvars.ContextVar[TenantContext | None] = contextvars.ContextVar(
    "sentinel_tenant", default=None
)


def _exact(context: object) -> TenantContext:
    if type(context) is not TenantContext:
        raise TenantContextError("a TenantContext is required")
    return context


def current_tenant() -> TenantContext:
    """The bound tenant; raises when none is bound (no global default)."""
    context = _CURRENT.get()
    if context is None:
        raise TenantContextError("no tenant is bound")
    return context


@contextmanager
def bound_tenant(context: TenantContext) -> Iterator[TenantContext]:
    """Bind ``context`` for this task or thread; refuse a different nested one."""
    context = _exact(context)
    outer = _CURRENT.get()
    if outer is not None and outer != context:
        raise TenantContextError("a different tenant is already bound")
    token = _CURRENT.set(context)
    try:
        yield context
    finally:
        _CURRENT.reset(token)


V = TypeVar("V")


class _Partition(Generic[V]):
    """One tenant's entries, used only under that tenant's lock."""

    def __init__(self, entries: dict[tuple[str | int, ...], V], capacity: int):
        self._entries = entries
        self._capacity = capacity

    def get(self, parts: tuple[str | int, ...], default: Any = None) -> Any:
        return self._entries.get(TenantKey("x", parts).parts, default)

    def set(self, parts: tuple[str | int, ...], value: V) -> None:
        parts = TenantKey("x", parts).parts  # validates the parts
        if parts not in self._entries and len(self._entries) >= self._capacity:
            raise TenantCapacityError("this tenant's partition is full")
        self._entries[parts] = value

    def pop(self, parts: tuple[str | int, ...], default: Any = None) -> Any:
        return self._entries.pop(TenantKey("x", parts).parts, default)

    def __len__(self) -> int:
        return len(self._entries)


class TenantScopedMap(Generic[V]):
    """In-memory state partitioned by tenant; every operation names one tenant.

    ``atomic(context)`` holds that tenant's lock for a multi-key operation
    (the shape a future SQL implementation maps to one transaction). There is
    no way to read, write, list or count across tenants, and a full partition
    refuses only its own tenant's new keys.
    """

    def __init__(self, *, capacity_per_tenant: int = 100_000) -> None:
        """Create an empty map."""
        if type(capacity_per_tenant) is not int or capacity_per_tenant < 1:
            raise ValueError("capacity_per_tenant must be a positive int")
        self._capacity = capacity_per_tenant
        self._guard = threading.Lock()
        self._partitions: dict[str, tuple[threading.RLock, dict[Any, V]]] = {}

    def _partition(self, context: object) -> tuple[threading.RLock, dict[Any, V]]:
        tenant = _exact(context).tenant_id
        with self._guard:
            part = self._partitions.get(tenant)
            if part is None:
                part = (threading.RLock(), {})
                self._partitions[tenant] = part
            return part

    @contextmanager
    def atomic(self, context: TenantContext) -> Iterator[_Partition[V]]:
        """One tenant's partition under its lock (multi-key atomicity)."""
        lock, entries = self._partition(context)
        with lock:
            yield _Partition(entries, self._capacity)

    def get(
        self, context: TenantContext, *parts: str | int, default: Any = None
    ) -> Any:
        """The value at ``parts`` in this tenant, or ``default``."""
        with self.atomic(context) as part:
            return part.get(parts, default)

    def set(self, context: TenantContext, *parts: str | int, value: V) -> None:
        """Store ``value`` at ``parts`` in this tenant."""
        with self.atomic(context) as part:
            part.set(parts, value)

    def pop(
        self, context: TenantContext, *parts: str | int, default: Any = None
    ) -> Any:
        """Remove and return the value at ``parts`` in this tenant."""
        with self.atomic(context) as part:
            return part.pop(parts, default)

    def size(self, context: TenantContext) -> int:
        """How many entries this tenant holds."""
        with self.atomic(context) as part:
            return len(part)
