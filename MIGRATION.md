# Migrating from DEC v0.1 to v0.2 (software 0.1.0 → 0.2.0)

Short version: **a v0.1 certificate needs nothing to keep verifying.** To
*become* v0.2 it needs `dec_version: "0.2"` — and the new binding fields only
if the run executed a declared flow. Every new field is optional.

## Revision of 2026-10-11 within v0.2 (implemented 2026-10-14; software stays 0.2.0)

**Nothing changes for an existing artifact.** Every field the revision adds
is optional and every certificate, run certificate and trust bundle valid
before it validates and verifies unchanged — including the retained v0.1
fixture and the Wave 2 `quote-issue@2.0.0` shapes. What is new, for an
operator who adopts the mechanisms:

- **Effect steps.** Declare `effect: true` in the flow (or pass
  `effect=True`). Before the step, `Authority.authorize_step(...)` chains a
  policy-decision record signed by the policy authority's key
  (`AuthorityStore.init_policy_authority()` / CLI `init-policy-authority`;
  published as `policy_authorities[]`); the step certificate then carries
  `subject.idempotency_key_commitment` and `subject.attempt_id` and reuses
  the record's `intended_inputs` commitment as its `inputs.commitment`;
  after the step, `Authority.complete_step(...)` chains completion evidence.
  Gate 2f refuses an effect-step certificate with no preceding matching
  `allow`; closure refuses `completion-missing` unless you pass
  `completion_none={step_id: reason}`.
- **Approvals.** A `human_approval` attestation is signed with the
  approver's own key (`sign_approval(...)`, `MemoryKeyProvider` for tests),
  registered with `AuthorityStore.register_approver()` (CLI
  `register-approver`; published as `approvers[]`), and cited through
  `authorize_step(..., approval=<doc>)`. Store it beside the chain as
  `approvals/<sha256 hex of the signed attestation>.json`.
- **Grants and children.** Pass `task_grant=<digest>` to every issue /
  authorize / complete call of a run (gate 2h refuses a differing or missing
  value once the run has one) and `children=[{run_id,
  task_grant_commitment}]` on a spawning step; closure aggregates
  `manifest.children[]`. Keep child runs where `--runs-dir` can find them
  (`<dir>/<run_id>/run.dec.json`, or any layout — the verifier indexes every
  `run.dec.json` below the directory by `subject.run_id`).
- **Closure fields.** `issue_run(..., outcome=, termination=,
  terminated_at=, via={step_id: "on_fail" | ["on_fail", "primary"]})`.
  `outcome` must be a declared outcome of the resolved flow (default set
  `allow, block, clarify, review, error`).
- **Claims.** `issue_step(..., claims=[...])`; for a path-level claim,
  publish the field's salt in the referenced step's outputs disclosure file
  (`fields: {"/decision": "<salt>"}`) so the verifier can check it.
- **Hosted methods.** `method.kind: "hosted"` with the configuration
  record's digest, class ND1 (never ND0), evidence `configuration_record`
  with `replay: "none"`; enter the digest in the method map with profile
  `hosted`.
- **Verifier.** `--trust-bundle` is needed to verify authorization evidence
  and approvals (a single `--pubkey` resolves `keys[]` only); new inputs
  `--approvals DIR` (default `<dir>/approvals`) and `--runs-dir DIR`; new
  exit code **3** = evidence verified but findings from steps 1c/1d (the run
  is `NOT CLEAN`); the default key material is now `trust-bundle.json`
  beside the run or in an ancestor directory, else `issuer-pubkey.pem`.
- **File layout of a run directory.** Besides `step-<sid>.dec.json` and
  `run.dec.json`: `authorization-<sid>[.attempt-<n>].dec.json`,
  `completion-<sid>[.attempt-<n>][.<status>].dec.json`,
  `step-<sid>.attempt-<n>.dec.json` for retries (disclosure files
  `<sid>.attempt-<n>-inputs.json` / `-outputs.json`), `approvals/<digest
  hex>.json`. File names are informational — the verifier orders members by
  `chain.position` and classifies them by `kind`.

## Certificates (`dec_version` `"0.1"` → `"0.2"`)

**What still works unchanged.** A `"0.1"` step or run certificate validates
under the v0.2 schema and verifies with `verify_dec.py` 0.2.0; the verifier
prints `WARNING dec_version 0.1 ... accepted; verified under v0.1 rules (no
flow binding)` per certificate and applies no flow-binding check to it (a
`"0.1"` document may not carry the v0.2 fields — the schema enforces that).
The retained v0.1 signed example is a test fixture
(`tests/fixtures/legacy-v0.1/`) and CI verifies it on every commit.

One caveat, stated plainly: v0.1 tooling canonicalized with a JCS-compatible
*subset*; 0.2.0 canonicalizes with an RFC 8785 library. The two agree on the
value types inside v0.1 certificate bodies (strings, integers, the short
decimals in `model.params` and `probes`), so **signatures and chain digests
of v0.1 certificates verify unchanged**. They disagree on floats with an
integral value (`18600.0`, which RFC 8785 serializes as `18600`), on float
exponents, and on object keys outside the Basic Multilingual Plane. A v0.1
*disclosure* whose payload contains such a value therefore no longer
recomputes to its committed value under 0.2.0 (`disclosed-mismatch`). The
certificate is intact — the commitment was computed over different bytes.
Either keep opening such commitments with the retired subset
(`json.dumps(obj, sort_keys=True, separators=(",", ":"),
ensure_ascii=False).encode()`), or re-issue the run under 0.2.0. The
committed v0.1 example was regenerated rather than migrated, which is the
canon's rule for signed artifacts.

**To become v0.2.**

1. `dec_version: "0.2"` on step and run certificates (new issuance only —
   never edit a signed certificate; re-issue it).
2. Optional, when the run executed a declared flow (binding B3/B4):
   - step certificate `subject.flow: {id, version, step}` with
     `subject.step_id == flow.step`;
   - step certificate `subject.trace_id` (32 lowercase hex); `subject.run_id`
     equals it unless you declared an explicit run id (then both are recorded
     and the verifier notes `explicit-run-id`);
   - run certificate `subject.flow: {id, version}` and `subject.trace_id`,
     and `flow_step` on every manifest entry whose certificate is bound.
3. Nothing else changes: evidence types, commitments, chain arithmetic,
   signature and digest rules are as in v0.1; the new fields are signed like
   every other field.

## Verifier flags (`tools/verify_dec.py` / `dec-verify`)

- Unchanged: `--dir`, `--pubkey`, `--trust-bundle`. Exit 0/1 semantics
  unchanged for evidence.
- New: `--flow-registry DIR` (repeatable) — enables the registry half of step
  1b (FB4) and the conformance reading; without it that half is reported
  `UNCHECKED`, never passed.
- New: `--disclosure DIR`, `--methods DIR` — override the default
  `<dir>/disclosure` and `<dir>/methods` (falling back to `examples/methods`).
- New: `--require-convergent` — exit **2** (not 1) when the conformance
  reading is not convergent; the evidence verdict and exit 1 are untouched.
- `--pubkey` now defaults to `issuer-pubkey.pem` found in `--dir`, its
  parent, or `examples/`, so `--dir examples/flow-bound` needs no flag.
- Output: per-step verdicts now name the paper's vocabulary
  (`flow-binding-mismatch`, `chain-broken`, `signature-invalid`,
  `disclosed-mismatch`, `structural-invalid`); a `flow binding (step 1b):`
  summary line precedes the `RUN VERDICT`; the `CONFORMANCE READING` block,
  when present, follows it.

## Trust bundle (`dec-trust/0.1` → `dec-trust/0.2`)

- A `dec-trust/0.1` bundle is accepted unchanged by the verifier.
- `dec-trust/0.2` = `dec-trust/0.1` + optional `flow_registries[] {id, ref,
  public_key_pem?}`. `ref` is a repo-root-relative path (resolved by the
  verifier relative to the bundle's directory, then the working directory) or
  a URL (not resolved offline). `public_key_pem` is only a slot: with no
  signed registry material the verifier reports the registry content as
  unauthenticated.
- `AuthorityStore.trust_bundle()` emits `dec-trust/0.2`; add a registry with
  `dec_authority.py register-flows --id ... --ref ...`.

## Authority API (`tools/dec_authority.py`)

- `issue_step(run_id, step_id, klass, method, inputs, outputs, environment,
  evidence)` is unchanged and still issues an unbound certificate. New
  keyword-only arguments: `flow={id, version, step}` (then `step_id` may be
  `None`), `trace_id` (then `run_id` may be `None`), `reason` (recorded with a
  `class_downgrade` note). `Authority(..., flow_registry=DIR)` is required for
  bound issuance; without it every bound request is refused `flow-not-found`.
- `PolicyError` now carries `.reason` (`nd0-unregistered`, `model-missing`,
  `flow-not-found`, `method-digest`, `class-upgrade`, `schema`, `run-binding`)
  beside the message.
- The state directory gains `issuance-log.jsonl`.

## Diagram documents

`docs/diagrams/dec-components.topology.yaml` moved from `diagram.spec/v0.1`
to `v0.2` (a one-line change plus the new `flows` node); the vendored v0.2
validator still accepts v0.1 Topology documents. The Mermaid sequence
diagrams of `docs/architecture.md` are replaced by
`docs/diagrams/*.interaction.yaml`.
