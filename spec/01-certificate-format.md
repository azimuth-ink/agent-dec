# DEC Certificate Format v0.2

Normative definition: [`schemas/dec.schema.json`](schemas/dec.schema.json)
(JSON Schema 2020-12, `oneOf` stepCertificate | runCertificate). Full design
rationale: paper §3–§6; the flow and trace bindings: paper §4.3–§4.4, §6.4.

**Changes from v0.1** (all additive; every v0.1 certificate remains valid):

- `dec_version` is `"0.2"`. Verifiers MUST accept `"0.1"` certificates, with
  a warning; a v0.1 certificate carries no flow binding and is verified
  exactly as before.
- Step certificate `subject` gains two optional fields: `flow {id, version,
  step}` and `trace_id`.
- Run certificate `subject` gains two optional fields: `flow {id, version}`
  and `trace_id`; each `manifest.steps[]` entry gains an optional
  `flow_step`.
- Consistency rules FB1–FB4 (below) and the conformance reading of the
  manifest.
- `dec.step_cert_digest` / `dec.run_cert_digest` span attributes are defined
  here as the digests the chain already uses.
- Reference tooling canonicalizes with an RFC 8785 library (v0.1 used a
  JCS-compatible subset; see CHANGELOG).
- Terminology reconciled with the companion publications: *step* (the unit
  of a run and of a flow), *run*, *flow*, *nondeterminism class*, *method*,
  *certificate*, *attestation*, *run certificate* carry the shared
  definitions (paper §1.4).

## Canonicalization & digests
- Canonical form: RFC 8785 (JCS). Production implementations MUST use full
  JCS. As of v0.2 the reference tooling (`tools/make_example.py`,
  `tools/verify_dec.py`, `tools/dec_authority.py`) canonicalizes with an
  RFC 8785 library; v0.1 tooling used a JCS-compatible subset (sorted keys,
  minimal separators, UTF-8) that was exact for the v0.1 example's value
  types and is recorded, with its caveat, in CHANGELOG.
- **Signature** = Ed25519 over canonical form *without* `signature`.
- **Certificate digest** = sha256 over canonical form *with* `signature`.
- **Chain**: `chain.prev` of step *n* = digest of signed step *n−1*
  (`"genesis"` at position 1). Run certificate signs the manifest (per-step
  digests) and `head` (final step digest). Fan-out: Merkle node over branch
  heads (profile; disclosed in paper §4.1, deferred to a later version — not
  implemented in v0.2 tooling).
- New v0.2 fields participate in canonicalization, signing and digesting
  like any other field; a binding cannot be altered after issuance without
  breaking the signature.

## Subject block (v0.2)

Step certificate `subject`:

| Field | Required | Form | Meaning |
|---|---|---|---|
| `run_id` | yes | `^[A-Za-z0-9._:-]{1,128}$` | the run; equals `trace_id` unless an explicit run id was declared (FB2) |
| `step_id` | yes | `^[a-z][a-z0-9_-]{0,31}$` | the step within the run; equals `flow.step` when bound (FB1) |
| `class` | yes | `ND0 \| ND1 \| ND2 \| ND3` | nondeterminism class as issued |
| `flow` | optional | `{id, version (semver), step}` | the declared `flow.spec` step this certificate is bound to; present iff the run executes a declared flow |
| `trace_id` | optional | `^[0-9a-f]{32}$` | W3C Trace Context trace id of the run's trigger span |

Run certificate `subject`:

| Field | Required | Form | Meaning |
|---|---|---|---|
| `run_id` | yes | as above | the run |
| `flow` | optional | `{id, version}` | the declared flow the run executed; present iff any step certificate carries `subject.flow` |
| `trace_id` | optional | as above | as above; equals every step certificate's `trace_id` |

Run certificate `manifest.steps[]` entries: `{step_id, class, cert_digest,
flow_step?}`. `flow_step` is present iff the step certificate with that
`cert_digest` carries `subject.flow`, and then equals its `subject.flow.step`.
An entry without `flow_step` inside a flow-bound run is a step that ran
outside the declaration (see *Conformance reading*). `class` remains the
canonical class field; no `nd_class` mirror is added.

## Flow and trace binding — consistency rules (normative when the fields are present)

- **FB1 (step ↔ declared step).** `subject.flow` present ⇒
  `subject.step_id == subject.flow.step`.
- **FB2 (run ↔ trace).** `subject.trace_id` present ⇒ `subject.run_id ==
  subject.trace_id`, unless an explicit run id was declared and bound to the
  trace (the trigger span then carries `flow.run_id`, paper §4.3). A
  certificate whose `run_id` differs from its `trace_id` therefore asserts
  that an explicit run id was declared; a verifier reports this as the
  informational note `explicit-run-id`, not a failure, because the trigger
  span that would confirm it is not among its inputs.
- **FB3 (run certificate ↔ step certificates).** The run certificate's
  `subject.flow.{id, version}` and `subject.trace_id`, when present, equal
  those of every step certificate in its manifest; each manifest entry's
  `flow_step` equals the corresponding step certificate's
  `subject.flow.step`.
- **FB4 (declaration, when a flow registry is supplied).** The flow
  `flow.id@flow.version` resolves in the registry and declares a step with
  id `flow.step`; for `class` ND0 or ND1, `method.digest` equals the declared
  step's `method.digest` (binding B5); `class` is not more deterministic than
  the declared step's `nd_class` when one is declared (a less deterministic
  class is the informational note `class-downgrade`). A step whose flow
  declaration carries no `nd_class` is unconstrained by the declaration: any
  class may be issued, and the certificate's class is the only class of
  record; a declared step with a `method.digest` but no `nd_class` still
  requires digest equality.

Any FB1–FB4 violation yields the per-step verdict `flow-binding-mismatch`,
carrying the reason (`step-id` for FB1, `run-binding` for FB3,
`flow-not-found`, `method-digest` or `class` for FB4). Without a registry, FB4 is reported as *unchecked*, never as
passed. These checks are verification step 1b (paper §5); they sit beside
the evidence checks and never upgrade an evidence verdict.

## Span attributes (the join to telemetry)

`dec.step_cert_digest` on the hosting component's boundary span is the
JCS-canonical sha256 of the **signed** step certificate — the same digest
`chain.prev` and `manifest.steps[].cert_digest` use — so span and chain
agree. `dec.run_cert_digest` on the trigger span, set at run end, is the
same digest of the signed run certificate. The full attribute namespace
(`flow.id`, `flow.version`, `flow.step`, …) is owned by the companion
`flow.spec` and coverage publications and reproduced in paper §4.3. A span
attribute is an operator-emitted label that lets a reader *find* the
certificate; it is not itself evidence.

## Conformance reading of the manifest (binding B6)

When the run certificate carries `subject.flow` and a flow registry is
supplied, a verifier MAY report, **separately from and after** the evidence
verdict, how the realized step DAG compares to the declared one:

- Let *R* be the manifest's `flow_step` values in chain order, with entries
  lacking `flow_step` marked *unbound*; let *D* be the declared flow's steps
  with their `next` relation (the linear default applies where `next` is
  absent, as in the companion validator).
- **Divergent** if any entry is unbound or names a step not in *D*; or if
  some step id repeats in *R* without a declared `kind: loop` step on the
  cycle; or if the order of *R* is not a topological order of *D* restricted
  to the steps that ran (a declared `loop` step may precede an ancestor).
- **Absent** if a declared step has no entry in *R*, except a step reachable
  only through a branch not taken at a declared `choice`.
- **Convergent** otherwise.
- A `loop` step whose repeat count exceeds the flow's `bound.max` is
  reported as divergent when `on_exceed: flag` and as a failed run when
  `on_exceed: fail`; the certificate layer records the count, the flow
  decides what it means.

The reading is a statement about the *shape* of what ran, with evidence; it
is not a pre-execution authorization, it does not change any step's evidence
verdict, and it says nothing about whether the plan was wise (paper §6.4,
§8). Fan-in with partial success, compensating paths and long-gap
asynchronous completion are under-specified in this reading (paper §8).

## Nondeterminism levels & evidence
| Level | Meaning | Evidence type | Verifier behavior |
|---|---|---|---|
| ND0 | deterministic (restricted runtime) | `replay_recipe` | bit-replay when method+inputs disclosed |
| ND1 | bounded selection | `selection_record` | membership in committed candidate set |
| ND2 | constrained generation | `conformance_report` | validate report provenance + freshness |
| ND3 | open generation | `conformance_report` | same; no output claim evaluated |

`environment.model` (id, version, params) is **required for ND1–ND3** —
enforced by the verifier.

When the step is flow-bound and the declared step carries `nd_class`, the
issued `class` may be less deterministic than declared (recorded as a
`class_downgrade` note at issuance and `class-downgrade` at verification),
never more (refused at issuance; `flow-binding-mismatch` at verification).
When the declared step carries no `nd_class`, any class may be issued and
the certificate's class is the only class of record. The declaration bounds
what a certificate may claim; it is not evidence that the claim is true.

## Commitments & selective disclosure
`salted-jcs-sha256`: commitment = sha256(salt ‖ JCS(payload)). Certificates
are publishable and PII-free; disclosure = handing (payload, salt) to an
authorized verifier, per field.

## ND0 runtime profile (det-runtime-profile-1)
No ambient clock, no network, no unseeded randomness, pinned dependencies,
pinned float semantics. ND0 claims outside the profile MUST fail certification.

## Adapters (wrapper contract)
An adapter intercepts step boundaries and calls:
`certify_step(run_id, step_id, class, method_ref, inputs, outputs, env) -> DEC`.
It never alters step execution. v0.2 adds two optional keyword arguments,
`flow={id, version, step}` and `trace_id`, which the authority copies into
`subject` after applying the issuance policy (spec 02); the v0.1 call shape
remains valid and produces an unbound certificate. Reference generator:
`tools/make_example.py` (emits the cargo-load-margin run and the flow-bound
`quote-issue` run under `examples/flow-bound/`).
