# ADR-0005 — Hosted methods, ND2 steps, and the one runtime rule

**Status:** accepted (2026-10-31; session S4, software 0.3.0-dev)

## Context

The authority's gate decides what a certificate may claim: ND0 only for a
method digest registered to a deterministic-runtime profile (gate 2),
ND1 `hosted` only for an entered configuration record with
`configuration_record` evidence (gate 2j), an effect-step certificate only
after a preceding `allow` (gate 2f). A runtime adapter that asks for more
than the gate allows, or that quietly asks for less, would misrepresent
what ran.

## Decision

The adapter certifies ND0 steps with `evidence.type: replay_recipe`
(its `runtime_constraints` the method's registered profile) and lets the
gate refuse an unregistered method; ND1 `hosted` steps with a
`configuration_record` (`replay: none`, the record's digest); ND2/ND3
steps as attestations in the existing shape (`conformance_report`, with
the detail the caller supplies). It never claims more than the gate
allows and never downgrades a claim on its own: a refusal (`PolicyError`)
is surfaced to the caller and kept in `Recorder.refusals` with its
reason, never swallowed.

The adapter adds exactly one rule beyond the gate: **the callable of an
effect step is not executed after a `deny`** (nor without a decision
chained by the same recorder). The gate would withhold the certificate
anyway; the adapter withholds the execution, because a certificate rule
cannot reach a side effect that already happened. A `deny` is chained as
evidence like an `allow`. This is a runtime rule, not a certificate rule:
the verifier's `effect-without-authorization` finding is what a run would
show if a runtime executed anyway.

## Consequences

- An unregistered ND0 method is a `nd0-unregistered` refusal the caller
  sees; the caller may re-issue the step as ND2-attested — the adapter
  does not do it for them.
- A `StepFailed` carries a `report` (the completion's) and `outputs` (the
  certificate's; by default the report), so an ND0 effect step whose
  computation succeeded and whose action failed stays replayable.
- The runner's `effect()` returns `denied` with the evidence; `FlowRunner`
  takes the step's `on_fail` from there.

## Alternatives rejected

- **Automatic downgrade to ND2 on refusal**: the issuing policy of the
  paper (§7) leaves the degraded claim to the runtime, and a silent
  downgrade would hide the refusal from the operator.
- **Executing the effect and letting the verifier find it**: the finding
  exists for runtimes that do; the reference runtime should not.
- **A pre-execution check that mirrors the gate's rules**: the gate is the
  only policy; the adapter's rule is the smallest one that reaches the
  side effect.
