#!/usr/bin/env python3
"""LangGraph binding of the DEC runtime adapter (S4 unit R3; ADR-0003) —
installed as `agent_dec.adapters.langgraph`.

A LangGraph node is a step: the state the node receives is the step's
certified inputs, the delta it returns is the step's certified outputs,
and the node's declared nondeterminism class and method are what its
certificate carries. `certified_node` wraps one node function for
`StateGraph.add_node`; `certify_graph` wraps every node of a built
`StateGraph` from a declaration dict. Nothing about the graph's edges,
state schema or checkpointing changes: the certificate layer is a wrapper
at the node boundary, not a new runtime (paper §3).

    rec = Recorder(authority, out_dir)
    g = StateGraph(State)
    g.add_node("limits_check", certified_node(rec, "limits_check", limits_check, klass="ND0", method=...))
    g.add_node("notify", certified_node(rec, "notify", notify, klass="ND0", method=..., effect=True, policy=policy))
    ...
    g.compile().invoke(state)
    rec.close(termination="completed")

State values must be JSON (the commitment scheme commits to RFC 8785
JSON): a non-JSON value in the state a node receives, or in the delta it
returns, is an AdapterError naming the key, never a silent str(). A state
that is not a mapping (a Pydantic model schema) is refused the same way.

An effect node (`effect=True`, with a policy callable) runs through
`Recorder.effect`: authorization evidence before the node executes, the
certificate, completion evidence after. A node whose effect was denied is
not executed and raises EffectNotCompleted (status `denied`); a node whose
attempts ended `failed` or `unknown` raises it too — a graph that wants to
degrade catches it in an outer node or an edge; the evidence is already
chained either way. The binding records; it does not decide (ADR-0001).

Optional dependency: `pip install agent-dec[langgraph]` (langgraph pinned
to the version this binding was exercised against). Importing this module
without langgraph raises ImportError at the point of use, not at import.
"""
import inspect
import pathlib
import sys
from typing import Any, Callable, Optional

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from runtime import AdapterError, EffectResult, Recorder, require_json  # noqa: E402

__all__ = ["certified_node", "certify_graph", "EffectNotCompleted"]


class EffectNotCompleted(Exception):
    """An effect node did not complete: `status` is denied (the policy said
    so; the node was not executed), failed (every attempt failed) or
    unknown (the result is ambiguous and no reconciliation answered).
    `result` is the Recorder's EffectResult with every attempt's evidence."""

    def __init__(self, step_id: str, result: EffectResult):
        super().__init__(f"effect step {step_id}: {result.status}")
        self.step_id, self.result, self.status = step_id, result, result.status


def _state_inputs(step_id: str, state) -> dict:
    """The node's state as the step's inputs: a mapping of JSON values."""
    if not isinstance(state, dict):
        raise AdapterError(f"{step_id}: the state is {type(state).__name__}, not a mapping; the binding certifies "
                           "dict / TypedDict state schemas (serialize a model state in the node)")
    require_json(state, f"{step_id} state")
    return dict(state)


def _delta(step_id: str, ret):
    """The node's return value as the step's outputs: None -> {}; a dict as
    is; a langgraph Command -> its `update` (the delta it carries)."""
    if ret is None:
        return {}, ret
    if isinstance(ret, dict):
        return ret, ret
    update = getattr(ret, "update", None)
    if type(ret).__name__ == "Command" and (update is None or isinstance(update, dict)):
        return (update or {}), ret
    raise AdapterError(f"{step_id}: the node returned {type(ret).__name__}; a certified node returns a state delta "
                       "(dict, None, or a Command carrying a dict update)")


def _accepts_config(fn) -> bool:
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    return "config" in params or len([p for p in params.values() if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]) >= 2


def certified_node(recorder: Recorder, step_id: str, fn: Callable, *, klass: str, method: Optional[dict] = None,
                   effect: bool = False, policy: Optional[Callable] = None, environment: Optional[dict] = None,
                   evidence_type: Optional[str] = None, evidence_detail: Optional[dict] = None,
                   claims: Optional[list] = None, idempotency_key: Any = None, attempts_max: int = 1,
                   reconcile: Optional[Callable] = None) -> Callable:
    """Wrap a node function: `node(state[, config])` executes `fn` through
    `recorder.step` (or `recorder.effect` when `effect=True`, which needs
    `policy`) and returns the delta `fn` returned. `klass`, `method`,
    `environment`, `evidence_type`, `evidence_detail`, `claims` are the
    certificate's; `idempotency_key` (a string, or a callable of the
    state; default one key per invocation of the node in this run),
    `attempts_max` and `reconcile` concern an effect node."""
    if effect and policy is None:
        raise AdapterError(f"{step_id}: an effect node needs a policy callable")
    takes_config = _accepts_config(fn)
    cert_kw = dict(klass=klass, method=method, environment=environment, evidence_type=evidence_type,
                   evidence_detail=evidence_detail, claims=claims)
    visits = {"n": 0}

    def node(state, config=None):
        inputs = _state_inputs(step_id, state)
        visits["n"] += 1
        returned = {}

        def call(i):
            ret = fn(i, config) if takes_config else fn(i)
            delta, returned["value"] = _delta(step_id, ret)
            require_json(delta, f"{step_id} delta")
            return delta
        if not effect:
            recorder.step(step_id, call, inputs, **cert_kw)
            return returned["value"]
        key = (idempotency_key(inputs) if callable(idempotency_key) else idempotency_key) \
            or f"{recorder.run_id}:{step_id}:{visits['n']}"
        result = recorder.effect(step_id, call, inputs, policy=policy, idempotency_key=str(key),
                                 attempts_max=attempts_max, reconcile=reconcile, **cert_kw)
        if result.status != "completed":
            raise EffectNotCompleted(step_id, result)
        return returned["value"]
    node.__name__ = getattr(fn, "__name__", step_id)
    node.__doc__ = getattr(fn, "__doc__", None)
    return node


def certify_graph(graph, recorder: Recorder, declarations: dict):
    """Wrap every node of a built (not yet compiled) `StateGraph`:
    `declarations` maps each node name to the `certified_node` keyword
    arguments (`klass`, `method`, `effect`, `policy`, ...; `step_id` when
    the certificate's step id differs from the node name). A node without
    a declaration is an AdapterError: every node of a certified graph is a
    step with a class of record. Returns the graph."""
    from langgraph.utils.runnable import coerce_to_runnable
    missing = [n for n in graph.nodes if n not in declarations]
    if missing:
        raise AdapterError(f"no declaration for node(s) {', '.join(missing)}: every node of a certified graph needs klass and method")
    for name, spec in list(graph.nodes.items()):
        decl = dict(declarations[name])
        step_id = decl.pop("step_id", name)
        original = spec.runnable

        def call(state, config=None, _r=original):
            return _r.invoke(state, config)
        wrapped = certified_node(recorder, step_id, call, **decl)
        graph.nodes[name] = spec._replace(runnable=coerce_to_runnable(wrapped, name=name, trace=False))
    return graph
