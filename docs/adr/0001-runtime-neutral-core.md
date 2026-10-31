# ADR-0001 — A runtime-neutral core first: `agent_dec.runtime`

**Status:** accepted (2026-10-31; session S4, software 0.3.0-dev)

## Context

The paper's adoption claim (§3) is that the certificate layer is a wrapper
at step boundaries, not a new runtime: an operator's deterministic islands
are already there and can start being signed. Until S4 the repository
proved that claim only with a generator (`tools/make_example.py`) that
issues certificates for payloads it holds; nothing executed a step and
issued its certificate at the boundary. Agent frameworks differ in how
they represent a step (a node, a tool call, a state transition), so
binding one framework first would have put framework conventions into the
code that owns commitments and chain calls.

## Decision

The adapter is a Python library any runtime calls at its step boundaries:
`agent_dec.runtime` (canonical source `tools/runtime.py`, force-included
into the wheel like the other tools). It owns what an issuing authority
does not: the commitments (RFC 8785 JCS plus per-field salts — the
existing `salted_commitment` scheme), the disclosure store beside the
chain, the member files of one run in the example generator's layout, and
the calls into `Authority.issue_step / authorize_step / complete_step /
issue_run`. Its surface is `Recorder.step`, `Recorder.authorize`,
`Recorder.effect` and `Recorder.close`.

It never decides policy. Authorization evidence comes from a
caller-supplied **policy callable** — `policy(PolicyRequest) -> {decision,
policy_version, reason?, limits?, expiry?, approval?, ...}` — whose return
value becomes the policy-decision record the authority assembles and the
policy authority's key signs. The adapter records what came back; how the
decision was reached is not its business and is not described anywhere in
this repository (paper §4.6.1).

## Consequences

- Any runtime (the `FlowRunner` of ADR-0002, the LangGraph binding of
  ADR-0003, a hosted runtime in S5) produces run directories the existing
  verifier reads unchanged: `dec-verify --dir <out>`.
- The three file-layout helpers (`dump`, `step_stem`, `unique`) and the
  per-field disclosure moved from the generator into the adapter; the
  generator imports them back, so one definition serves both and the
  signed example set is unchanged.
- A refusal (`PolicyError`) is surfaced to the caller and kept in
  `Recorder.refusals`; the adapter neither swallows nor downgrades a claim
  (ADR-0005).
- The adapter commits to JSON only: a non-JSON payload is an
  `AdapterError` naming the offending key, never a silent `str()`.
- What the adapter does not do: it does not make a step correct or a
  decision right; it records that a step ran with these commitments and
  that a decision was obtained before an effect step ran.

## Alternatives rejected

- **Binding a framework first** (LangGraph, or Step Functions as
  `05-next-sessions.md` first named): framework conventions would have
  shaped the commitment and chain code; the binding is now a thin layer
  over the core (ADR-0003), and Step Functions needs AWS to exercise
  (S5).
- **Putting the adapter inside `dec_authority.py`**: the authority's gate
  is the only policy and owns chain state; execution, disclosure and file
  layout are a different concern with a different trust boundary.
- **A policy callable that returns only allow/deny**: the record needs
  `policy_version`, `as_of`, `limits`, `expiry` and `approval_ref` to be
  evidence (B16, B11, B15); the callable returns the record's fields.
