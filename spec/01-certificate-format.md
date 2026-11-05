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

**Changes within v0.2, revision of 2026-10-11** (all additive; every
certificate valid before the revision remains valid; `dec_version` stays
`"0.2"`). Each item is an independent unit and can be removed without
touching the others:

- Claims manifest: optional `claims[]` on step certificates and
  attestations; verifier step 1c; findings `claim-unreferenced`,
  `claim-order`, `claim-commitment-mismatch` (paper §4.5).
- Effect-step subject fields: optional `subject.idempotency_key_commitment`
  and `subject.attempt_id` (paper §4.6.4); optional
  `subject.task_grant_commitment` and `children[]` (paper §4.6.3).
- Artifact kinds `authorization` (policy-decision record, paper §4.6.1) and
  `completion` (paper §4.6.4), chained like step certificates.
- Attestation type `human_approval` (paper §4.6.2).
- `method.kind: hosted` with evidence type `configuration_record`
  (paper §3).
- Run manifest: `outcome`, `termination`, per-step `via` (paper §6.4);
  `children[]`; per-step `completion: none` with reason.
- Verifier step 1d; findings `effect-without-authorization`,
  `authorization-expired`, `authorization-stale`, `sod-violation`,
  `approval-payload-mismatch`, `cancellation-not-propagated`,
  `retry-without-reconciliation`; inputs `--disclosure`, `--runs-dir`.
- Span attributes `dec.authz_cert_digest`, `dec.completion_cert_digest`,
  `dec.approval_digest`.
- Conformance reading: declared degradation, latched re-entry, outcome
  rule, termination, attempt collapsing, cancellation propagation.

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
- **Evidence artifacts in the chain (revision 2026-10-11).** Artifacts of
  `kind: authorization` and `kind: completion` occupy chain positions
  exactly as step certificates do (`chain.position`, `chain.prev`, the same
  sign-then-digest rule). `head` is the digest of the final chain member,
  whatever its kind. `manifest.steps[]` lists step certificates only; the
  evidence artifacts are covered by the chain arithmetic (every member's
  digest is in its successor's `prev`, and the last one's is `head`)
  without appearing as manifest steps. A `human_approval` attestation is
  **not** a chain member: it is referenced by digest (`approval_ref`) from
  authorization evidence and supplied to the verifier beside the chain
  (`approvals/<sha256 hex>.json` or `--approvals`), as a disclosure is.

## Subject block (v0.2)

Step certificate `subject`:

| Field | Required | Form | Meaning |
|---|---|---|---|
| `run_id` | yes | `^[A-Za-z0-9._:-]{1,128}$` | the run; equals `trace_id` unless an explicit run id was declared (FB2) |
| `step_id` | yes | `^[a-z][a-z0-9_-]{0,31}$` | the step within the run; equals `flow.step` when bound (FB1) |
| `class` | yes | `ND0 \| ND1 \| ND2 \| ND3` | nondeterminism class as issued |
| `flow` | optional | `{id, version (semver), step}` | the declared `flow.spec` step this certificate is bound to; present iff the run executes a declared flow |
| `trace_id` | optional | `^[0-9a-f]{32}$` | W3C Trace Context trace id of the run's trigger span |
| `task_grant_commitment` | optional (revision 2026-10-11) | `sha256:` + 64 hex | digest of the task grant `{task_id, scope, expiry}` the run executes under (`scope` is itself a digest); the same value on every step certificate and authorization evidence of the run (B13) |
| `idempotency_key_commitment` | optional (revision 2026-10-11) | `sha256:` + 64 hex | effect steps: `salted-jcs-sha256` commitment to the idempotency key under which the external system deduplicates the action; the same value on the step's authorization and completion evidence (B10) |
| `attempt_id` | optional (revision 2026-10-11) | integer ≥ 1 | effect steps: the attempt counter under that key, starting at 1; present iff `idempotency_key_commitment` is |

Step certificates and attestations may additionally carry, at top level
(revision 2026-10-11): `claims[]` (see *Claims manifest*) and
`children[]` (see *Task grants and children*).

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

### Run manifest additions (revision 2026-10-11)

| Field | Unit | Required | Form | Meaning |
|---|---|---|---|---|
| `manifest.outcome` | degradation | optional | name matching `^[a-z][a-z0-9_-]*$` | the run's declared terminal outcome; when the run is flow-bound it MUST be one of the flow's declared-or-default `outcomes` (default `allow, block, clarify, review, error`) — binding B9 |
| `manifest.termination` | degradation | optional | `completed \| failed \| cancelled \| expired` | how the run ended, as a lifecycle state distinct from `outcome`; a run can be `cancelled` while `allow`ed and can complete in `block` |
| `manifest.terminated_at` | degradation | optional | RFC 3339 instant | the instant at which the run's `termination` state was reached; written at closure by the authority alongside `termination`. When absent, the run certificate's `issued_at` stands in — in particular as the parent's cancellation instant for binding B14 |
| `manifest.steps[].via` | degradation | optional | `primary \| on_fail` | the edge by which this step was reached: the declared `next` path, or a declared degradation edge of the preceding step; absent means `primary` |
| `manifest.steps[].completion` | completion | optional | `{status: "none", reason}` | on an effect step's entry: the authority closed the run without completion evidence for this step and says why (binding B10's explicit alternative); never used when completion evidence exists |
| `manifest.children[]` | grants | optional | `[{run_id, task_grant_commitment}]` | every child run spawned by a step of this run, aggregated from the spawning step certificates' `children[]` |

The manifest records the edge each step arrived by and the outcome and
termination the run ended in; it does not say whether failing, degrading,
blocking or cancelling was right (paper §6.4).

*Erratum 2026-11-05.* `manifest.steps` MAY be empty: a run in which no step
certificate was issued (its first effect step was denied) closes over its
authorization members, is bound to the flow they name (FB3 reads them when
no step certificate exists), and reads *absent*.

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

## Claims manifest (`claims[]`) — revision 2026-10-11

Optional on step certificates and attestations. Rationale: paper §4.5.

```json
"claims": [
  { "kind": "value",    "ref": { "step_id": "s4", "path": "/decision" }, "commitment": "sha256:…" },
  { "kind": "citation", "ref": { "step_id": "s3" },                      "commitment": "sha256:…",
    "rendered": "sha256:…" }
]
```

| Field | Required | Form | Meaning |
|---|---|---|---|
| `kind` | yes | `value \| citation` | a figure the output asserts, or a source the output cites |
| `ref.step_id` | yes | as `step_id` | a step certificate or attestation earlier in the same run chain |
| `ref.path` | optional | JSON Pointer (RFC 6901) | a field of the referenced step's output; absent means the whole output |
| `commitment` | yes | `sha256:` + 64 hex | without `path`: the referenced certificate's `outputs.commitment`; with `path`: the commitment to that field under the referenced step's `salted-jcs-sha256` scheme and that field's salt (the per-field commitment selective disclosure already relies on) |
| `rendered` | optional | `sha256:` + 64 hex | a commitment to the form in which the claim appears in this step's own output; reserved for a later profile that annotates rendered output, not checked in this revision |

**Claims-completeness.** The presence of `claims[]` — even empty — is the
operator's declaration that the step asserts no checkable value or citation
beyond the manifest. Absence of `claims[]` is not a declaration; a step
without it produces no claim findings.

**Binding B8 (claim ↔ commitment).** Each claim's `commitment` equals the
referenced step's committed output (or disclosed field) digest; the
referenced step precedes the claiming step in chain order.

**Verification step 1c (reference integrity).** For each claim, in order:

- `ref.step_id` resolves to a chain member of this run (a step certificate
  or attestation; evidence artifacts are not valid targets) → else finding
  `claim-unreferenced`;
- that member's `chain.position` is less than the claiming artifact's →
  else `claim-order`;
- without `path`: `commitment` equals the member's `outputs.commitment`;
  with `path`: when the referenced field is disclosed (`--disclosure`),
  `commitment` equals the recomputed per-field commitment, and when it is
  not disclosed the claim is reported *unchecked* → mismatch is
  `claim-commitment-mismatch`.

The step compares digests and chain positions; it never opens the claiming
step's output and never parses prose. Reference integrity says a claimed
value or source was committed earlier in the chain; it does not say the
value is correct or that the cited source bears on it (paper §4.5).

## Effect steps: evidence artifacts — revision 2026-10-11

An **effect step** (declared `effect: true` in `flow.spec`, or marked by the
adapter) has, besides its step certificate, chained evidence before and
after it. Rationale: paper §4.6. The four parts below are independent units.

### Authorization evidence (`kind: authorization`) — the policy-decision record

Issued *before* the effect step executes, signed by a **policy authority**
key (`policy_authorities[]` in the trust bundle, spec 02).

```json
{
  "dec_version": "0.2",
  "kind": "authorization",
  "subject": { "run_id": "…", "step_id": "s6", "flow": { "id": "…", "version": "…", "step": "s6" },
               "trace_id": "…", "task_grant_commitment": "sha256:…",
               "idempotency_key_commitment": "sha256:…", "attempt_id": 1 },
  "decision": { "decision_id": "…", "decision": "allow", "reason": "…",
                "policy_version": "sha256:…", "as_of": "<RFC 3339>",
                "limits": "sha256:…", "expiry": "<RFC 3339>", "approval_ref": "sha256:…" },
  "intended_inputs": { "commitment": "sha256:…", "scheme": "salted-jcs-sha256" },
  "chain": { "position": 6, "prev": "sha256:…" },
  "issuer": { "id": "…", "key_id": "…" }, "issued_at": "…",
  "signature": { "alg": "Ed25519", "value": "…" }
}
```

| Field | Required | Meaning |
|---|---|---|
| `subject` | yes | as for a step certificate, without `class`; `step_id` names the effect step; `idempotency_key_commitment` and `attempt_id` equal the step certificate's (B10); `task_grant_commitment` equals the run's (B13) |
| `decision.decision_id` | yes | the policy authority's identifier for the decision |
| `decision.decision` | yes | `allow \| deny`. A `deny` is evidence; a certificate for the step MUST NOT follow it (see 1d) |
| `decision.reason` | optional | free text; `policy-unavailable` is the reserved value for a fail-closed decision taken because the policy could not be consulted |
| `decision.policy_version` | yes | digest of the versioned policy artifact consulted |
| `decision.as_of` | yes | freshness instant of the relationship/entitlement state the decision used (B16) |
| `decision.limits` | optional | an opaque commitment to the limits the decision carries; not opened by the verifier |
| `decision.expiry` | optional | instant after which the decision no longer authorizes the action |
| `decision.approval_ref` | optional | digest of a `human_approval` attestation the decision cites (below) |
| `intended_inputs` | yes | commitment to the intended action's inputs; equals the effect step certificate's `inputs.commitment` (same scheme and salt) |

The record says a decision was obtained, what it was, under which policy
version and as of when; nothing in this format records how the decision
was made, and this specification does not describe making it (paper
§4.6.1).

### Human approval (`kind: attestation`, `type: human_approval`)

Signed by the approver's own key (`approvers[]` in the trust bundle). Not a
chain member; referenced by digest from `decision.approval_ref` and
recorded on the hosting span as `dec.approval_digest`.

```json
{
  "dec_version": "0.2",
  "kind": "attestation",
  "type": "human_approval",
  "subject": { "run_id": "…", "flow": { "id": "…", "version": "…", "step": "s6" },
               "task_grant_commitment": "sha256:…" },
  "intended_action": { "commitment": "sha256:…", "scheme": "salted-jcs-sha256" },
  "validity": { "not_before": "<RFC 3339>", "not_after": "<RFC 3339>" },
  "issuer": { "id": "…", "key_id": "…" }, "issued_at": "…",
  "signature": { "alg": "Ed25519", "value": "…" }
}
```

| Field | Required | Meaning |
|---|---|---|
| `subject` | optional | the run, declared step and grant the approval is given for, when known at approval time; `run_id` may be absent for an approval given before the run exists |
| `intended_action` | yes | commitment to the intended action — operation, target, material parameters, resource version — as the effect step's input payload, under the step's scheme and salt, so that it equals the step certificate's `inputs.commitment` when the action is unchanged (B15) |
| `validity` | yes | the window within which the approval may be cited; the effect step's `issued_at` MUST fall inside it |
| `issuer` | yes | the approver; `key_id` resolves in `approvers[]`, never in `keys[]` |

**Binding B11 (approver ↔ key).** The attestation verifies against an
approver key in the trust bundle; the approver key id ≠ the issuer key id
of the step certificate it is cited for and ≠ any `method_correctness`
attester for that method. **Binding B15 (approval ↔ payload).** When
authorization evidence carries `approval_ref`, the effect step's
`inputs.commitment` equals the approval's `intended_action.commitment`.
A human approval is an input the decision may cite; recording it does not
make an approval an authorization: a `deny` that cites an approval is a
`deny`, and an approved action is authorized by a decision record issued
after the approval and citing it (paper §4.6.2).

### Task grants and children

**Binding B13 (grant ↔ run).** Every step certificate and authorization
evidence of a run carries the same `subject.task_grant_commitment`. A step
that spawns a child run carries, at top level:

```json
"children": [ { "run_id": "…", "task_grant_commitment": "sha256:…" } ]
```

naming each child's run id and the digest of the child's own grant; the run
manifest aggregates these as `manifest.children[]`. The child run is its own
chain under its own grant, closed by its own run certificate, verified on
its own.

**Binding B14 (cancellation ↔ children).** A run with
`manifest.termination: cancelled` whose manifest lists `children[]` is
convergent only if every child's run certificate has `manifest.termination
∈ {cancelled, completed}` and `issued_at` not later than the parent's
cancellation instant plus the flow's declared `cancel_propagation_s`, where
the parent's cancellation instant is its manifest's `terminated_at`, or its
run certificate's `issued_at` when absent; otherwise finding
`cancellation-not-propagated`. The verifier loads child
run certificates from `--runs-dir <dir>` (one subdirectory per `run_id`);
without it, or without the declaration, the check is *unchecked*.

Scope containment — that a child's grant lies within its parent's, or an
action within its grant — is the grant issuer's check, not the verifier's:
the verifier sees digests only (paper §4.6.3, §8).

### Completion evidence (`kind: completion`)

Issued *after* the effect step executes, by the issuing authority, from the
hosting component's report (and, for `reconciled`, from the external
system's answer to a query by the same idempotency key).

```json
{
  "dec_version": "0.2",
  "kind": "completion",
  "subject": { "run_id": "…", "step_id": "s6", "flow": { "id": "…", "version": "…", "step": "s6" },
               "trace_id": "…", "task_grant_commitment": "sha256:…",
               "idempotency_key_commitment": "sha256:…", "attempt_id": 1 },
  "status": "completed",
  "outputs": { "commitment": "sha256:…", "scheme": "salted-jcs-sha256" },
  "external_ref_commitment": "sha256:…",
  "chain": { "position": 8, "prev": "sha256:…" },
  "issuer": { "id": "…", "key_id": "…" }, "issued_at": "…",
  "signature": { "alg": "Ed25519", "value": "…" }
}
```

| Field | Required | Meaning |
|---|---|---|
| `subject` | yes | as for the authorization evidence; `idempotency_key_commitment` and `attempt_id` equal the step certificate's (B10) |
| `status` | yes | `completed \| failed \| unknown \| reconciled`. `unknown`: the result was ambiguous (timeout, lost response) — a timeout is not evidence that a write failed. `reconciled`: the result the external system reported when queried afterwards for the same key |
| `outputs` | yes | commitment to what the step (or, for `reconciled`, the external query) reported; not opened by the verifier |
| `external_ref_commitment` | optional | commitment to the reference the external system returned (message id, transaction id) |

**Binding B10 (effect ↔ evidence).** An effect step's certificate is
preceded in the chain by its authorization evidence and followed by its
completion evidence (or the manifest entry records `completion: {status:
none, reason}`); all three carry the same `idempotency_key_commitment` and
`attempt_id`. **Attempts.** Each attempt of an effect step shares the key
commitment, increments `attempt_id`, and has its own certificate and
completion. **Binding B17 (reconciliation ↔ retry).** An attempt with
`attempt_id > 1` is preceded in the chain by a completion evidence for the
previous attempt with `status ∈ {failed, reconciled}`; a retry after
`unknown` without a `reconciled` completion is finding
`retry-without-reconciliation`. Completion evidence records what the step
reported and, when reconciled, what the external system reported; it does
not prove the external effect occurred — only the external system can
(paper §4.6.4). *Erratum 2026-11-05.* After an `unknown` that no
`reconciled` completion resolves, the run takes the step's declared
degradation path (`on_fail`; a failed termination when none is declared)
and does not retry under the same key (B17). `attempt_id` counts
executions, not decisions: a `deny` is chained under the attempt it
refused and consumes no attempt number.

### Verification step 1d (effect evidence) — findings

Applies to every step certificate that is an effect step: declared
`effect: true` when the declaration is supplied, or otherwise carrying
`subject.idempotency_key_commitment` or named by authorization or
completion evidence in the chain. An undeclared effect step with none of
these is, to the verifier, an ordinary step. Reported in four independent
parts:

| Part | Check | Finding |
|---|---|---|
| (a) authorization | a `kind: authorization` member precedes the certificate with `decision: allow`, equal `idempotency_key_commitment` and `attempt_id`, `intended_inputs.commitment == inputs.commitment`, signed by a `policy_authorities[]` key; a `deny` followed by a certificate, or an `allow` for different intended inputs, is the same finding | `effect-without-authorization` |
| (a) authorization | `decision.expiry`, when present, is not before the certificate's `issued_at` | `authorization-expired` |
| (a) authorization | with the declaration: `decision.as_of ≥ issued_at − max_decision_age_s` (B16); without it: *unchecked* | `authorization-stale` |
| (a) authorization | an `allow` that no step certificate follows for the same key and attempt (the step was cancelled, or the run closed, after its authorization; erratum 2026-11-05) — a `deny` followed by nothing is the refusal honoured | note `authorization-unconsumed` |
| (b) approval | with `approval_ref`: the attestation is supplied and its digest matches (no approvals input: *unchecked*), it verifies against an `approvers[]` key whose `key_id` ≠ the step certificate's issuer `key_id` and ≠ any `method_correctness` attester for the method (B11) | `sod-violation` |
| (b) approval | `intended_action.commitment == inputs.commitment` (B15) | `approval-payload-mismatch` |
| (b) approval | the step's `issued_at` lies within `validity` | `authorization-expired` |
| (c) grants | one `task_grant_commitment` across every step certificate and authorization evidence of the run (B13); a differing or (in a granted run) missing value is reported on the existing verdict `flow-binding-mismatch` with reason `grant` — the run-binding consistency of FB3 extended to the grant | (reason on an existing verdict) |
| (c) children | parent `termination: cancelled` with `children[]`: each child from `--runs-dir` verifies and has `termination ∈ {cancelled, completed}` and `issued_at ≤ T + cancel_propagation_s`, where *T* is the parent manifest's `terminated_at`, or the parent run certificate's `issued_at` when absent (B14); without the directory or the declaration: *unchecked* | `cancellation-not-propagated` |
| (d) completion | a `kind: completion` member follows the certificate with equal key and attempt, or the manifest entry carries `completion: {status: none, reason}` (B10); a certificate with neither is the informational note `completion-missing` (the run was closed without saying why), and becomes the finding in the next row when a later attempt exists | note `completion-missing` |
| (d) attempts | `attempt_id > 1` ⇒ the previous attempt's completion exists with `status ∈ {failed, reconciled}` (B17) | `retry-without-reconciliation` |

Findings add no values to the per-step verdict set: each is reported beside
the verdict of the step it names, the run report lists every finding, and a
run with any finding is not reported as clean. A finding never upgrades a
verdict and a verdict never hides a finding. None of these checks reads a
payload.

## Hosted set-bounded methods (`method.kind: hosted`) — revision 2026-10-11

`method.kind` is an optional field of `method` with the enum
`artifact | hosted` (mirroring `flow.spec`); the default when absent is
`artifact`, meaning `method.digest` is the digest of the executable artifact,
as before. For `hosted`:

- `method.digest` is the sha256 of the method's **configuration record** —
  a JCS-canonical document `{provider, model, version, template_digest}`
  — not of an executable;
- the step's `class` is `ND1` (a set-bounded output) and never `ND0`; ND2
  remains the class for hosted generation;
- `evidence.type` is `configuration_record` (accepted on ND1–ND3) with
  `detail.replay: "none"`;
- the verifier validates the configuration record's digest when the record
  is disclosed and **never attempts replay** for a `hosted` method; the
  per-step verdict is `verified-attested`.

A hosted set-bounded output is attested by configuration provenance; it is
not replayable and its certificate says so (paper §3).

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

Revision 2026-10-11 adds three attributes on the boundary span of an effect
step's hosting component, each the same sign-then-digest sha256 of the
signed artifact it names: `dec.authz_cert_digest` (the authorization
evidence; set before execution), `dec.completion_cert_digest` (the
completion evidence; set after completion) and `dec.approval_digest` (the
`human_approval` attestation the authorization cites; only when present).
Their rows in the shared attribute table are reproduced in paper §4.3. The
companion coverage method counts, for effect steps, the fraction of spans
whose `dec.authz_cert_digest` verifies; that is a measure of how much is
carrying evidence, not of what the evidence says.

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

### Reading extended for declared degradation, attempts and cancellation (revision 2026-10-11)

Applied after the rules above, each as an independent unit:

- **Declared degradation (binding B9).** Every `via: on_fail` entry in a
  run certificate manifest follows a declared degradation edge of the flow
  at the recorded `flow.version` — a per-step `on_fail`, or the
  `{to | outcome}` form of `bound.on_exceed` or `attempts.on_exceed`;
  `manifest.outcome` is in the flow's declared-or-default `outcomes`. The
  entry is convergent iff such an edge leads from the preceding entry's
  step to it; an `outcome` so reached is convergent iff it is the declared
  target; `manifest.outcome` outside that set ⇒ divergent. A step whose
  declared `on_fail` edge carries `latch: true` and that is followed, after
  the edge was taken, by any entry on the primary path ⇒ divergent (latched
  re-entry). `block` reached by `on_fail` from a step not declared ND0/ND1
  ⇒ divergent (reason `gate-authority`, B12). The `on_exceed` keywords keep
  their earlier readings (`fail`: failed run; `flag`: divergent
  `loop-exceeded`); neither is read against `manifest.outcome`.
  *Erratum 2026-11-05.* A `{to | outcome}` or `fail` exit is taken *in
  place of* iteration `max + 1`, so a capped loop's count is `max`: a loop
  step that is the run's last entry with count `max`, the run ending in its
  `on_exceed` outcome (`fail` ≡ `{outcome: error}`), has taken that exit
  (convergent by declaration; successors not absent); a count above `max`
  keeps the readings above. A latched re-entry is by construction an
  undeclared edge — every `to` edge is a step-graph edge, so every declared
  path from the edge's target stays within its reach — which a runtime that
  executes only declared edges cannot produce.
- **Termination.** `termination ∈ {cancelled, expired}` with the
  termination recorded is convergent as far as the path goes: the steps
  that ran are read against the declaration as above, and the steps that
  did not run are not *absent* findings. `termination: completed` with a
  declared step missing is read as before.
- **Attempts collapse.** Consecutive entries with the same `flow_step`
  whose certificates share `subject.idempotency_key_commitment` and carry
  increasing `attempt_id` are one declared step for the reading; a count
  above the declared `attempts.max` follows `on_exceed`. *Erratum
  2026-11-05.* The authority refuses attempt `max + 1` (spec 02, gate 2i),
  so the `on_exceed` edge is taken when attempt `max` has failed, in place
  of the attempt the bound forbids: a count *reaching* `attempts.max`
  whose run then ends in the `on_exceed` outcome (or continues at the
  `on_exceed` step via `on_fail`) has taken that exit; a count above `max`
  occurs only in an ungated chain and keeps the reading above.
- **Cancellation propagation (binding B14).** With `--runs-dir`, a
  cancelled parent's children are checked as in step 1d(c); a
  `cancellation-not-propagated` finding makes the parent's reading
  divergent.

Conformance says the realized path was declared; it says nothing about
whether degrading, retrying or cancelling was right (paper §6.4).

## Nondeterminism levels & evidence
| Level | Meaning | Evidence type | Verifier behavior |
|---|---|---|---|
| ND0 | deterministic (restricted runtime) | `replay_recipe` | bit-replay when method+inputs disclosed |
| ND1 | bounded selection | `selection_record` | membership in committed candidate set |
| ND2 | constrained generation | `conformance_report` | validate report provenance + freshness |
| ND3 | open generation | `conformance_report` | same; no output claim evaluated |

`environment.model` (id, version, params) is **required for ND1–ND3** —
enforced by the verifier.

An ND1 step with `method.kind: hosted` (revision 2026-10-11) carries
`configuration_record` in place of the ND1 evidence type above, and the
verifier's behaviour for it is *validate configuration provenance; no
replay* (see *Hosted set-bounded methods*).

When the step is flow-bound and the declared step carries `nd_class`, the
issued `class` may be less deterministic than declared (recorded as a
`class_downgrade` note at issuance and `class-downgrade` at verification),
never more (refused at issuance; `flow-binding-mismatch` at verification).
When the declared step carries no `nd_class`, any class may be issued and
the certificate's class is the only class of record. The declaration bounds
what a certificate may claim; it is not evidence that the claim is true.

*Erratum 2026-11-05 — a failed replayable step.* An ND0 certificate is a
replay claim only when the committed output is the method's own output for
the committed inputs (a failure report in its place verifies
`disclosed-mismatch`): a failed execution is certified ND0 only when the
failure is the method's result — an effect step then records the failure
on its completion evidence — and otherwise, if at all, as an attestation
of that execution (class ND2 on that certificate, a `class-downgrade`
under the declaration). The reference adapter refuses a replay claim
without the method's output.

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

Revision 2026-10-11 adds optional keyword arguments, each independent:
`claims=[…]` (the claims manifest, copied verbatim); `task_grant=<digest>`
and `children=[…]` (grant and spawned-child references); for effect steps
`effect=True`, `idempotency_key=<commitment>` and `attempt=<n>`, with two
further calls, `authorize_step(...)` before the step (the authority
forwards the assembled record to the policy authority for signature and
chains the result) and `complete_step(..., status, outputs,
external_ref=None)` after it. The generator emits the regenerated example
set listed in paper §7 — the flow-bound run with the s5 claims manifest and
the s6 effect-step triple, the approval and reconciliation variants, the
cancelled parent/child pair, and the negatives — each from its own
generator function so that a unit's artifacts can be dropped without
regenerating the others. No example digest is ever written by hand.

*Erratum 2026-11-05.* The contract above is the *receiving* form; the
reference adapter of software 0.3.0 (`agent_dec.runtime.Recorder`,
`docs/runtime-adapter.md`) also offers the *executing* form,
`step(step_id, fn, inputs, …)`, which calls the step's callable between the
two boundaries, `method` and class defaulting to the declared step's. A
declared flow declares no data flow: a step's inputs are whatever the
hosting runtime handed it at its boundary, and disclosure is per field of
that object.
