# ADR-0002 — A minimal declared-flow runner ships with the adapter: `FlowRunner`

**Status:** accepted (2026-10-31; session S4, software 0.3.0-dev)

## Context

The adoption claim needs something that is "a real runtime" and executes
a declared flow — so that a run's manifest can be read against the
declaration it executed (paper §6.4) — without being an agent framework.
S5 compiles declared flows to a hosted runtime and needs a reference to
be measured against.

## Decision

`agent_dec.flow_runner.FlowRunner(descriptor, steps, recorder_factory)
.run(trigger_inputs) -> RunResult` executes a `flow.spec/v0.2` descriptor
over `{step_id: StepImpl}` (a callable plus what its certificate carries)
and records every step through a `Recorder` (ADR-0001). It honours
`next` (with the linear default), `kind: choice | loop` (the callable
names the successor with `StepResult(to=...)`), `on_fail {to | outcome,
latch}`, a loop's `bound {max, on_exceed}` in all four forms (`fail`,
`flag`, `{to}`, `{outcome}`), `effect: true` with `attempts {max,
on_exceed}` (through `Recorder.effect`, so the policy callable decides
and the evidence triple is chained) and the declared `outcomes`; it
closes the run with `outcome`, `termination`, `terminated_at` and the
realized `via` map. The run state is one JSON object: the trigger inputs,
with each step's outputs — or failure report — merged in; a step's
certified inputs are the state it received.

The runner adds four runtime rules of its own, each a refusal that closes
the run `termination: failed` with a note, never a silent fix-up: a step
may only take a declared edge; a step is not re-entered off every
declared path from a latched edge's target (along declared edges this
holds by construction; the rule is the verifier's); a step repeats only on
a declared loop step's cycle (so every run is bounded); a loop step does
not begin iteration `bound.max + 1` unless `on_exceed` is `flag`. The
bound is a **hard cap** checked when the loop step's branch would begin
the next iteration; `flag` is the soft cap and continues. Attempts of an
effect step are capped at `attempts.max` the same way (the authority's
gate 2i refuses a further attempt anyway). Everything else is the gate's:
the runner refuses nothing the gate would allow and allows nothing it
refuses.

## Consequences

- `examples/runtime/run_quote_issue.py` executes the running example
  with Python stand-ins and leaves a run that verifies clean and
  convergent; its `--degraded` variant takes the latched `on_fail` edge.
- The verifier's conformance reading recognises a `bound.on_exceed` exit
  in `{outcome}` or `fail` form only when the loop step's count *exceeds*
  `max`, which a hard cap never produces; such runs read `absent` for the
  steps downstream of the loop. The `{to}` and `flag` forms read as
  intended. This is recorded as an under-specification in the S4
  hand-back; the runner's semantics follow the descriptor schema ("at
  iteration max + 1: fail = the run fails (hard cap)").
- An unresolved `unknown` completion is not retried (B17) and takes the
  step's `on_fail`; the evidence says `unknown`.
- Fan-out steps are not executed (sequential flows only).
- What the runner does not do: it does not make a step correct, a
  decision right or a degradation wise; it records that the declared path
  was taken and which edge each step arrived by.

## Alternatives rejected

- **Executing iteration `max + 1` and then applying `on_exceed`** (which
  the verifier's `{outcome}` and `fail` readings presuppose): it
  contradicts the descriptor's "hard cap" and the attempts rule the gate
  enforces, and a compiled runtime (S5) checks a counter before
  re-entering. The verifier's reading gap is reported instead.
- **Per-step input projection declared in the runner**: the data flow is
  not in the descriptor; the state-as-inputs rule is the one the LangGraph
  binding uses too (ADR-0003), and selective disclosure is per field.
- **Raising on a runtime-rule violation without closing the run**: the
  evidence must be complete; the run closes `failed` and the note says why.
