# The DEC runtime adapter (software 0.3.0-dev, session S4)

The certificate layer is a wrapper at step boundaries, not a new runtime
(paper §3). This document describes the wrapper the repository ships: a
runtime-neutral core (`agent_dec.runtime`), a minimal declared-flow
runner over it (`agent_dec.flow_runner`), and one agent-framework binding
(`agent_dec.adapters.langgraph`). The decisions behind it are recorded in
[`adr/`](adr/) (ADR-0001 … ADR-0005). The normative artifacts are
unchanged: [`../spec/01-certificate-format.md`](../spec/01-certificate-format.md)
and [`../spec/02-issuing-authority.md`](../spec/02-issuing-authority.md);
the adapter produces what they define and nothing else.

## What the adapter guarantees, and what it does not

It guarantees that every chain member it writes went through the issuing
authority's gate (chain fields are the authority's, never the caller's);
that commitments are the specification's `salted-jcs-sha256` over RFC 8785
JSON, with per-field salts where a claim points into a field; that the
files it writes follow the example generator's layout, so the reference
verifier reads a run directory unchanged (`dec-verify --dir <out>`); that
a refusal by the gate (`PolicyError`) reaches the caller and is kept in
`Recorder.refusals` with its reason, never swallowed or downgraded; and
that the callable of an effect step is not executed after a `deny` — the
one rule the adapter adds beyond the gate (ADR-0005).

It does not make a step correct, a decision right, a degradation wise or
an external effect happen. It records that a step ran with these
committed inputs and outputs, under this method and class as the
component asserted and the gate accepted; that a policy decision was
obtained before an effect step and what it was; and what the step
reported afterwards. The policy decision itself comes from a caller's
callable and nothing here describes making it. Keys stay file-grade:
`KeyProvider` is the seam a KMS-backed authority implements (ADR-0004).

### Six rules the first build left unstated (erratum 2026-11-05)

Each is now one sentence in the paper or spec (hand-back §6); this is what
the adapter does about it.

- **A failed replayable step.** An ND0 step's certificate is a replay claim
  only when the committed output is the method's own output for those
  inputs. `StepFailed(outputs=…)` / `Timeout(outputs=…)` supply it (for an
  effect step the failure goes on the completion); raised without one on
  an ND0 step, the adapter refuses with `AdapterError` rather than issue a
  certificate that would verify `disclosed-mismatch`. An execution that
  produced no such output is certified, if at all, as an attestation —
  `klass="ND2"` with the environment an attestation names.
- **After an unresolved `unknown`.** The runner takes the step's `on_fail`
  (or ends the run failed when none is declared) and does not retry under
  the same key; `unknown` is not evidence that the effect did not happen.
- **A run with no step certificate.** A run whose first effect step was
  denied (or that was cancelled before any step ran) closes with an empty
  manifest; its evidence is the authorization member(s), the run
  certificate is bound to the flow they name, and the reading is `absent`.
- **Inputs of a declared step** are whatever the hosting runtime handed the
  step at its boundary — the runner passes the accumulated state, the
  LangGraph binding the node's state; disclosure is per field of that
  object.
- **`attempt_id` counts executions, not decisions.** A `deny` is chained
  under the attempt it refused and consumes no attempt number; nothing
  follows it.
- **An `allow` with no certificate after it** (the step was cancelled, or
  the run closed, after its authorization) is reported by the verifier as
  the informational note `authorization-unconsumed`, never a finding.

The exits a bound provides are taken *in place of* the execution they
forbid: the runner never begins iteration `bound.max + 1` nor attempt
`attempts.max + 1` (the authority would refuse the latter), and the
verifier reads the exit at the bound (same erratum).

## API (the whole surface)

```python
from agent_dec.runtime import Recorder, StepResult, StepFailed, Timeout, Cancelled, PolicyRequest, AdapterError, method_map
from agent_dec.flow_runner import FlowRunner, StepImpl, RunResult
from agent_dec.adapters.langgraph import certified_node, certify_graph, EffectNotCompleted   # agent-dec[langgraph]

rec = Recorder(authority, out_dir, *, flow=None, trace_id=None, task_grant=None, clock=None, environment=None, agent_version=...)
outputs, cert = rec.step(step_id, fn, inputs, *, klass, method=None, environment=None, evidence_type=None,
                         evidence_detail=None, claims=None, attempt=1, idempotency_key=None, children=None)
record       = rec.authorize(step_id, inputs, policy, *, attempt=1, approval=None, idempotency_key=None)
result       = rec.effect(step_id, fn, inputs, *, policy, idempotency_key, attempts_max=1, reconcile=None, klass, method=None, ...)
run          = rec.close(*, outcome=None, termination="completed", via=None, completion_none=None, bundle=True)
result       = FlowRunner(descriptor, steps, recorder_factory, *, default_outcome=None).run(trigger_inputs, *, trace_id=None)
node         = certified_node(recorder, step_id, fn, *, klass, method=None, effect=False, policy=None, ...)
graph        = certify_graph(graph, recorder, declarations)
```

### `Recorder` — one run, one directory, every member through the gate

- `authority`: an `agent_dec.dec_authority.Authority` (its method map and
  flow registry are the gate's inputs; `method_map(directory)` builds the
  map from a directory of method artifacts and configuration records).
- `flow={id, version}` binds every member to that declared flow; the step
  id is the flow step id. Without it the run is unbound. `trace_id`
  defaults to a fresh trace id and `run_id` equals it. `task_grant` (a
  digest) rides on every member. `clock` stamps `terminated_at`.
  `environment` is the default `{image_digest, runtime[, model]}`.
- `step(step_id, fn, inputs, ...)` executes `fn(inputs)` and certifies it:
  disclosure files, the step certificate, the member file. It returns what
  the callable returned (a dict, or a `StepResult` — a dict with the
  control attributes `to`, `outcome`, `external_ref` that a runner reads
  and the adapter never commits). `method` defaults to the declared
  step's; `evidence_type` to the class's: ND0 `replay_recipe` with the
  method's registered profile, ND1 `hosted` `configuration_record`, ND2/ND3
  `conformance_report` with the caller's `evidence_detail`. A claims
  manifest passes through verbatim; an entry without a `commitment` takes
  it from the chain (the referenced certificate's `outputs.commitment`,
  or the disclosed field's for a path-level claim). A `StepFailed` is
  certified with its `outputs` (by default its `report`) and re-raised
  with `cert` attached. With `idempotency_key` the step is an effect step
  and must have been authorized through this recorder.
- `authorize(step_id, inputs, policy, ...)` asks the policy callable once
  — `policy(PolicyRequest) -> {decision: allow | deny, policy_version,
  reason?, limits?, expiry?, as_of?, decision_id?, approval?}` — and
  chains the policy-decision record the authority assembles and the
  policy authority's key signs. A cited `human_approval` is validated by
  the gate (B11, B15, its window) and written under `approvals/`. The
  intended inputs are committed once (`intend()`), under the salt the step
  certificate will reuse (B10, B15).
- `effect(step_id, fn, inputs, *, policy, idempotency_key, attempts_max, reconcile)`
  is the triple per attempt: authorization → the step → completion. The
  callable's outcome is the completion status — it returned (`completed`;
  a `StepResult.external_ref` is committed as `external_ref_commitment`),
  raised `StepFailed` (`failed`; `report` on the completion, `outputs` on
  the certificate), raised `Timeout` or `TimeoutError` (`unknown`: a
  timeout is not evidence that a write failed). After `unknown`,
  `reconcile(idempotency_key)` is asked once — returning `completed |
  failed | unknown`, optionally as `(status, report[, external_ref])` —
  and a `reconciled` completion is chained when it answered. A `failed`
  attempt is retried up to `attempts_max` under the same key (the gate
  refuses a retry binding B17 forbids). After a `deny` the callable is not
  executed and the result's status is `denied`. The key itself is never
  written; its salted commitment is shared by every attempt and its
  evidence.
- `close(...)` issues the run certificate (the gate checks `outcome`
  against the declared outcomes; `terminated_at` from the clock beside
  `termination`; `via` per step; `completion_none={step_id: reason}` for
  an effect step closed without completion) and writes `run.dec.json` and
  `trust-bundle.json` beside the chain.

### `FlowRunner` — a declared flow over Python callables

`FlowRunner(descriptor, steps, recorder_factory)`: `descriptor` is a
`flow.spec/v0.2` document (dict) or the path of its `.flow.yaml`; `steps`
maps each declared step id to a `StepImpl(fn, klass, method=None,
environment=None, evidence_type=None, evidence_detail=None, claims=None,
policy=None, reconcile=None, idempotency_key=None)`;
`recorder_factory(flow=, trace_id=) -> Recorder` is the seam a hosting
runtime supplies (which authority, which directory, which grant).
`run(trigger_inputs)` returns `RunResult(outcome, termination, path,
certificates, run, via, notes, recorder)`.

The run state is one JSON object: it starts as the trigger inputs; each
step's callable receives the state (its certified inputs) and what it
returns — outputs, or a failure report — is merged into it for the next
step. The runner honours `next` (linear default), `kind: choice | loop`
(the callable returns `StepResult(to=...)` naming a declared successor),
`on_fail {to | outcome, latch}`, a loop's `bound {max, on_exceed}` in all
four forms, `effect: true` with `attempts {max, on_exceed}` through
`Recorder.effect`, and the declared `outcomes` (a terminal step's
`StepResult(outcome=...)`, else `default_outcome`). It closes the run
with `outcome`, `termination` (`completed`; `failed` for `fail` and an
undeclared failure; `cancelled` when a callable raises `Cancelled`),
`terminated_at` and the realized `via` map.

Its own rules, each a refusal that closes the run `termination: failed`
with a note (ADR-0002): a step may only take a declared edge; a step is
not re-entered off every declared path from a latched edge's target; a
step repeats only on a declared loop step's cycle; a loop step does not
begin iteration `bound.max + 1` unless `on_exceed` is `flag` (the bound is
a hard cap, checked when the loop step's branch would begin the next
iteration). A denied effect step, a step whose attempts are exhausted
(`attempts.on_exceed`), and an `unknown` completion that no reconciliation
resolved (not retried, B17) take the step's declared degradation edge.
Fan-out steps are not executed.

### LangGraph binding

A node is a step: the state it receives is the certified inputs, the
delta it returns the certified outputs. `certified_node(recorder,
step_id, fn, *, klass, method, effect=False, policy=None, environment=,
evidence_type=, evidence_detail=, claims=, idempotency_key=,
attempts_max=1, reconcile=)` returns a node callable for
`StateGraph.add_node`; `certify_graph(graph, recorder, declarations)`
wraps every node of a built, uncompiled graph (`declarations[name]` holds
the same keyword arguments, plus `step_id` when it differs from the node
name). An effect node whose result is not `completed` raises
`EffectNotCompleted(status, result)`; after a `deny` the node was never
executed. State schemas: `dict` / `TypedDict`; a non-JSON value is an
`AdapterError` naming the key. Optional extra `agent-dec[langgraph]`,
pinned (`langgraph==0.2.60`).

## File layout of a run directory

```
<out>/
  step-<sid>[.attempt-<n>][.<position>].dec.json        step certificates (a repeated step keeps every certificate)
  authorization-<sid>[.attempt-<n>][.<decision>|.<position>].dec.json
  completion-<sid>[.attempt-<n>][.<status>|.<position>].dec.json
  run.dec.json                                          the run certificate
  trust-bundle.json                                     keys[], policy_authorities[], approvers[] (public halves)
  disclosure/<stem>-inputs.json, <stem>-outputs.json    {payload, salt[, fields: {<pointer>: <salt>}]}
  approvals/<sha256 hex>.json                           a cited human_approval attestation
```

Verify with `python3 tools/verify_dec.py --dir <out> [--flow-registry DIR]
[--methods DIR] [--require-convergent]`. The method artifacts the verifier
replays ND0 steps with are the ones the authority's method map named.

## Examples

`examples/runtime/run_quote_issue.py` executes the running example
`quote-issue@2.1.0` with Python stand-ins (s4 the real `limits-check`
calc, replayed; s5 an ND2 stub carrying the claims manifest; s6 the
effect step through a stub policy) into `examples/runtime/quote-issue/`;
`--degraded` makes s5 fail and the run take its latched `on_fail` edge to
s6. `examples/runtime/run_langgraph.py` runs a three-node graph (calc →
generation stub → effect). Both use ephemeral keys and regenerate their
output, which is git-ignored: the committed artifacts are the scripts, so
the signed example set of paper §7 stays exactly the one
`tools/make_example.py` produces. `tools/run_examples.sh` regenerates and
verifies all of them; CI does the same on every commit.

## Where a hosted runtime plugs in (S5)

Three seams, nothing else: `KeyProvider` (custody of the authority's and
the policy authority's keys), the policy callable (the decision a policy
engine renders, returned as the record's fields), and
`recorder_factory` (which authority, directory, grant and trace a run
gets). A runtime that compiles a declared flow re-implements the
`FlowRunner` rules in its own terms and calls the `Recorder` at its step
boundaries; the run directory it leaves is the same.
