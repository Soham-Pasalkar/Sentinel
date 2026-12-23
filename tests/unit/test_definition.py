"""M-8 stage 1: definition snapshots, digests and integrity pins."""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Annotated, Any

import pytest
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
)

from sentinel.definition import (
    DEFINITION_VERSION,
    DefinitionError,
    build_definition,
    dialect,
    pin_callable,
    pin_schema,
)
from sentinel.exceptions import RegistrationError
from sentinel.registry import ToolRegistry


class Golden(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str = Field(description="Absolute path", max_length=4096)
    limit: int = 10


def golden_fn(path, limit):
    return path


def define(registry=None, name="read", **kw):
    registry = registry or ToolRegistry()
    args = dict(arg_schema=Golden, destructive=False, sync_fn=golden_fn)
    args.update(kw)
    registry.register(name, **args)
    return registry.lookup(name).definition


# ------------------------------------------------------------ digest


#: Golden digests: identical on every supported Python (3.11, 3.12) with
#: the pinned Pydantic dialect. A change here is a contract change.
GOLDEN = {
    "plain": "td1:1e734842d8fdbc9c5a148d91cda448ff28aceb31c8776dbe0ebc6ad37a991195",
    "full": "td1:83ef575f826027724db7550f3f4bc1640176f3a24e3a3f00a34f01f1a5e0b815",
}


def test_golden_digests_are_stable():
    plain = define()
    full = define(
        effect="external",
        output_trust="untrusted",
        sensitive_output=True,
        timeout_seconds=2.5,
        call_limit=3,
        description="Reads one file.",
    )
    assert dialect().startswith("pydantic-2.")
    assert {"plain": plain.digest, "full": full.digest} == GOLDEN


def test_the_same_definition_gives_the_same_digest():
    assert define().digest == define().digest
    assert define().summary()["version"] == DEFINITION_VERSION


@pytest.mark.parametrize(
    "change",
    [
        {"destructive": True},
        {"effect": "none"},
        {"output_trust": "trusted"},
        {"sensitive_output": True},
        {"timeout_seconds": 1.0},
        {"call_limit": 2},
        {"call_limit": 2, "limit_group": "g"},
        {"description": "Reads a file."},
        {"description": "Reads a file.​"},  # an invisible change is a change
        {"effect": lambda a: "none"},
    ],
)
def test_every_security_relevant_field_changes_the_digest(change):
    base = define()
    changed = define(**change)
    assert changed.digest != base.digest


def test_authority_presentation_and_origin_are_separate_components():
    base = define()
    shown = define(description="text")
    remote = define(origin={"kind": "mcp", "server": {"id": "s"}, "remote_name": "r"})
    assert shown.authority_digest == base.authority_digest
    assert shown.presentation_digest != base.presentation_digest
    assert remote.authority_digest == base.authority_digest
    assert remote.digest != base.digest and remote.summary()["origin"] == "mcp"


def test_the_schema_dialect_is_part_of_the_authority(monkeypatch):
    from sentinel import definition

    base = define()
    monkeypatch.setattr(definition, "dialect", lambda: "pydantic-9.9")
    assert define().authority_digest != base.authority_digest


def test_unfingerprintable_definitions_are_refused():
    class Opaque(BaseModel):
        model_config = ConfigDict(extra="forbid", arbitrary_types_allowed=True)
        fn: Callable[[], None]

    with pytest.raises(RegistrationError, match="cannot be fingerprinted"):
        ToolRegistry().register(
            "t", arg_schema=Opaque, destructive=False, sync_fn=lambda fn: None
        )
    with pytest.raises(RegistrationError):
        define(presentation={"facing_schema": {"x": float("nan")}})
    with pytest.raises(RegistrationError):
        define(description=b"bytes")  # type: ignore[arg-type]


def test_summaries_hold_no_definition_text():
    d = define(description="Secret operating notes: cnry-def-1")
    text = repr(d) + repr(d.summary())
    assert "cnry-def-1" not in text and "Absolute path" not in text


# ------------------------------------------------------------ callables


def test_function_pins_detect_code_defaults_kwdefaults_and_closures():
    state = {"n": 0}
    bound = "a"

    def tool(x, y=1, *, z=2):
        return bound, state

    pin = pin_callable(tool)
    assert not pin.changed()
    tool.__defaults__ = (5,)
    assert pin.changed()
    tool.__defaults__ = pin_callable(tool).target.__defaults__
    pin = pin_callable(tool)
    tool.__kwdefaults__["z"] = 99
    assert pin.changed()
    tool.__kwdefaults__["z"] = 2
    assert not pin_callable(tool).changed()

    def plain(x, y=1, *, z=2):
        return x

    pin = pin_callable(plain)
    plain.__code__ = (lambda x, y=1, *, z=2: None).__code__
    assert pin.changed()


def test_closure_rebinding_is_detected_but_mutable_contents_are_the_boundary():
    def make():
        target = ["team"]

        def tool():
            return target

        def rebind():
            nonlocal target
            target = ["public"]

        return tool, rebind, target

    tool, rebind, contents = make()
    pin = pin_callable(tool)
    contents.append("x")  # reachable mutable state: documented trust boundary
    assert not pin.changed()
    rebind()
    assert pin.changed()


def test_methods_partials_instances_and_opaque_callables():
    class Svc:
        def run(self, x):
            return x

        def __call__(self, x):
            return x

    svc = Svc()
    method = pin_callable(svc.run)
    Svc.run = lambda self, x: None  # the class method replaced
    assert not method.changed()  # the bound method kept its own __func__
    inst = pin_callable(svc)
    Svc.__call__ = lambda self, x: None
    assert inst.changed()
    part = pin_callable(functools.partial(golden_fn, limit=1))
    assert not part.changed()
    assert pin_callable(len).kind == "opaque"
    d = define(sync_fn=print)
    assert "sync_fn:identity_only" in d.limitations
    with pytest.raises(DefinitionError):
        pin_callable(42)


# ------------------------------------------------------------ schemas


def _fresh():
    def after(v):
        if v == "evil":
            raise ValueError("no")
        return v

    class Inner(BaseModel):
        model_config = ConfigDict(extra="forbid")
        tag: str

        @field_validator("tag")
        @classmethod
        def no_x(cls, v):
            if "x" in v:
                raise ValueError("x")
            return v

    class Args(BaseModel):
        model_config = ConfigDict(extra="forbid")
        q: Annotated[str, AfterValidator(after)] = Field(max_length=5)
        inner: Inner | None = None

        @field_validator("q")
        @classmethod
        def no_y(cls, v):
            if "y" in v:
                raise ValueError("y")
            return v

    return Args, Inner, after


def _accepts(cls, value):
    try:
        cls.model_validate(value, strict=True)
        return True
    except ValidationError:
        return False


SWAP = (lambda cls, v: v).__code__


@pytest.mark.parametrize(
    "mutate",
    [
        "rebuild",
        "validator_reassigned",
        "field_validator_code",
        "nested_validator_code",
        "annotated_validator_code",
        "model_validate_override",
    ],
)
def test_schema_mutations_that_change_validation_are_detected(mutate):
    Args, Inner, after = _fresh()
    pin = pin_schema(Args)
    assert not pin.changed()
    if mutate == "rebuild":
        Args.model_fields["q"].metadata.clear()
        Args.model_rebuild(force=True)
        assert _accepts(Args, {"q": "toolongvalue"})
    elif mutate == "validator_reassigned":
        Other, _, _ = _fresh()
        Args.__pydantic_validator__ = Other.__pydantic_validator__
    elif mutate == "field_validator_code":
        fn = Args.__pydantic_decorators__.field_validators["no_y"].func
        getattr(fn, "__func__", fn).__code__ = SWAP
        assert _accepts(Args, {"q": "yy"})  # validation changed; JSON schema not
    elif mutate == "nested_validator_code":
        fn = Inner.__pydantic_decorators__.field_validators["no_x"].func
        getattr(fn, "__func__", fn).__code__ = SWAP
        assert _accepts(Args, {"q": "ok", "inner": {"tag": "x"}})
    elif mutate == "annotated_validator_code":
        after.__code__ = (lambda v: v).__code__
        assert _accepts(Args, {"q": "evil"})
    else:
        Args.model_validate = classmethod(lambda cls, obj, **k: None)
    assert pin.changed()


def test_metadata_edits_without_a_rebuild_change_nothing():
    Args, _, _ = _fresh()
    pin = pin_schema(Args)
    Args.model_fields["q"].metadata.clear()
    assert not _accepts(Args, {"q": "toolongvalue"})  # the validator still holds
    assert not pin.changed()


def test_reassigning_model_fields_is_harmless_or_detected():
    Args, _, _ = _fresh()
    pin = pin_schema(Args)
    try:
        Args.model_fields = {}  # type: ignore[misc]
    except Exception:  # noqa: BLE001 - refused by Pydantic: nothing to detect
        return
    assert pin.changed() or not _accepts(Args, {"q": "toolongvalue"})


def test_a_registered_schema_is_pinned_with_its_registration():
    Args, _, _ = _fresh()
    reg = ToolRegistry()
    reg.register(
        "t", arg_schema=Args, destructive=False, sync_fn=lambda q, inner=None: q
    )
    d = reg.lookup("t").definition
    assert d.verify() is None
    Args.model_rebuild(force=True)
    assert d.verify() == "schema"


def test_a_registered_callable_is_pinned_with_its_registration():
    def run(path, limit):
        return path

    reg = ToolRegistry()
    reg.register("t", arg_schema=Golden, destructive=False, sync_fn=run)
    d = reg.lookup("t").definition
    run.__defaults__ = (1, 2)
    assert d.verify() == "sync_fn"


def test_pinning_is_bounded_for_deep_or_cyclic_schemas():
    class Node(BaseModel):
        model_config = ConfigDict(extra="forbid")
        child: Node | None = None

    pin = pin_schema(Node)  # a self-reference is visited once
    assert not pin.changed()


def test_build_definition_rejects_non_models():
    class Spec:
        name = "x"
        arg_schema = dict

    with pytest.raises(DefinitionError):
        build_definition(
            spec=Spec,
            sync_fn=None,
            async_fn=None,
            effect_fn=None,
            presentation=None,
            origin=None,
        )


# ------------------------------------------------- review: mutation gaps


def test_a_partial_pins_the_function_it_wraps():
    def target(path, limit=1, *, mode="r"):
        return path

    pin = pin_callable(functools.partial(target, limit=2))
    assert not pin.changed()
    target.__kwdefaults__["mode"] = "w"
    assert pin.changed()


def test_belongs_to_requires_this_very_definition():
    from dataclasses import replace

    reg = ToolRegistry()
    reg.register("t", arg_schema=Golden, destructive=False, sync_fn=golden_fn)
    tool = reg.lookup("t")
    twin = build_definition(
        spec=tool.spec,
        sync_fn=tool.sync_fn,
        async_fn=None,
        effect_fn=None,
        presentation=None,
        origin=None,
    )
    assert tool.definition.belongs_to(tool)
    # Same spec and entry points, but another snapshot: not this registration.
    assert not tool.definition.belongs_to(replace(tool, definition=twin))
    assert not tool.definition.belongs_to(None)


def test_a_remote_check_that_raises_fails_closed():
    reg = ToolRegistry()

    def broken():
        raise ConnectionError("server gone")

    reg.register(
        "t",
        arg_schema=Golden,
        destructive=False,
        sync_fn=golden_fn,
        remote_verifier=broken,
        remote_state=broken,
    )
    d = reg.lookup("t").definition
    assert d.verify_remote() is False and d.remote_trusted() is False


# ------------------------------------- M-8 closeout: the callable boundary


@pytest.mark.parametrize(
    "mutate",
    [
        lambda f: setattr(f, "__defaults__", None),
        lambda f: setattr(f, "__defaults__", tuple([*f.__defaults__])),  # copy
        lambda f: f.__kwdefaults__.update(extra=1),
        lambda f: f.__kwdefaults__.pop("z"),
        lambda f: setattr(f, "__kwdefaults__", dict(f.__kwdefaults__)),  # copy
        lambda f: setattr(f, "__kwdefaults__", None),
    ],
    ids=[
        "defaults-removed",
        "defaults-equal-copy",
        "kwdefault-added",
        "kwdefault-removed",
        "kwdefaults-equal-copy",
        "kwdefaults-removed",
    ],
)
def test_every_rebinding_of_defaults_is_a_change(mutate):
    # Fail closed: even a value-equal replacement is a different object.
    def tool(x, y=1, *, z=2):
        return x

    pin = pin_callable(tool)
    mutate(tool)
    assert pin.changed()


def test_a_bound_method_pins_its_function_and_instance():
    class Svc:
        def run(self, x, *, audience="team"):
            return x

    svc = Svc()
    pin = pin_callable(svc.run)
    Svc.run.__kwdefaults__["audience"] = "public"  # the function itself
    assert pin.changed()
    other = pin_callable(Svc().run)
    assert not other.changed()
    assert pin_callable(svc.run).parts != other.parts  # another instance


def test_a_callable_instance_pins_its_class_and_call_function():
    class Tool:
        def __call__(self, x, *, audience="team"):
            return x

    class Other:
        def __call__(self, x, *, audience="team"):
            return x

    tool = Tool()
    pin = pin_callable(tool)
    Tool.__call__.__defaults__ = ("x",)  # the pinned __call__ changed
    assert pin.changed()
    tool2 = Tool()
    pin2 = pin_callable(tool2)
    tool2.__class__ = Other  # another class, another __call__
    assert pin2.changed()


def test_a_partial_keyword_mutated_in_place_is_a_change():
    part = functools.partial(golden_fn, limit=1)
    pin = pin_callable(part)
    part.keywords["limit"] = 999
    assert pin.changed()


def test_the_effect_classifier_is_pinned():
    def classify(arguments, *, strict=True):
        return "internal"

    reg = ToolRegistry()
    reg.register(
        "t", arg_schema=Golden, destructive=False, sync_fn=golden_fn, effect=classify
    )
    d = reg.lookup("t").definition
    classify.__kwdefaults__["strict"] = False
    assert d.verify() == "effect_classifier"


def test_reachable_state_is_outside_the_boundary():
    # Documented limitation (module docstring, docs/security/
    # definition_integrity.md): contents, instance state and globals are
    # application state and are not pinned.
    def tool(x, opts=[]):  # noqa: B006 - the mutable default under test
        return opts

    class Svc:
        audience = "team"

        def run(self, x):
            return self.audience

    pin = pin_callable(tool)
    tool.__defaults__[0].append("public")
    svc = Svc()
    method = pin_callable(svc.run)
    svc.audience = "public"
    assert not pin.changed() and not method.changed()


def _unused(_: Any) -> None:  # keeps the Any import used in annotations
    return None
