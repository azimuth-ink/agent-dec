# ADR-0003 — One real agent-framework binding: LangGraph

**Status:** accepted (2026-10-31; session S4, software 0.3.0-dev)

## Context

`05-next-sessions.md` named Step Functions as the first target; it needs
AWS to exercise and is S5's. A binding to a framework that runs in-process
proves the claim that nodes of an existing graph can be signed without
rebuilding the agent, and tests it in CI.

## Decision

`agent_dec.adapters.langgraph` (canonical source
`tools/adapters/langgraph_binding.py`) wraps LangGraph nodes as steps:
`certified_node(recorder, step_id, fn, *, klass, method=None,
effect=False, policy=None, ...)` returns a node callable for
`StateGraph.add_node`; `certify_graph(graph, recorder, declarations)`
wraps every node of a built graph from a declaration dict (`klass`,
`method`, `effect`, `policy`, ... per node; `step_id` when it differs
from the node name). The state a node receives is the step's certified
inputs; the delta it returns (a dict, `None`, or a `Command`'s `update`)
is the certified outputs. An effect node runs through `Recorder.effect`;
when its result is not `completed` the node raises `EffectNotCompleted`
with the chained evidence — after a `deny` the node was never executed.
Non-JSON state values are an `AdapterError` naming the key; a state that
is not a mapping (a model schema) is refused the same way.

The dependency is optional: `agent-dec[langgraph]`, pinned to
`langgraph==0.2.60` (the version this binding was exercised against; the
binding touches `StateGraph.nodes`, `StateNodeSpec._replace` and
`coerce_to_runnable`). Tests skip without it; one CI matrix leg installs
it.

## Consequences

- `examples/runtime/run_langgraph.py` (calc -> generation stub -> effect)
  leaves an unbound run that verifies with the existing verifier.
- The graph's edges, state schema and checkpointing are untouched; the
  binding records at the node boundary.
- A LangGraph graph has no declared flow, so its runs are unbound unless
  the caller gives the recorder a `flow` and names nodes after declared
  steps; the conformance reading then applies.

## Alternatives rejected

- **Step Functions first**: needs AWS; S5.
- **A binding that serializes non-JSON state with `str()`**: a
  commitment to a repr is a commitment to nothing checkable; the error is
  documented instead.
- **Degrading inside the node on a denied effect** (returning an empty
  delta): the graph would continue silently; raising lets a graph degrade
  deliberately while the evidence stays chained.
