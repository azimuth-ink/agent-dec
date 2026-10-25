# DEC Issuing Authority v0.2 (reference)

Companion to [`01-certificate-format.md`](01-certificate-format.md). Reference
implementation: [`tools/dec_authority.py`](../tools/dec_authority.py), exercised
end-to-end (issue → verify → rotate → revoke) by
[`tools/authority_demo.py`](../tools/authority_demo.py) in CI.

**Changes from v0.1** (all additive):

- Policy gate: when a request carries `subject.flow`, the authority resolves
  the declared flow from a configured **flow registry** and enforces binding
  B5 and the class rule (gate items 2b–2d below).
- Trust bundle format `dec-trust/0.2` with an optional `flow_registries[]`
  entry; `dec-trust/0.1` bundles remain accepted by verifiers.
- Issuance log gains the `class_downgrade` note.
- Terminology reconciled with the companion publications (paper §1.4).

**Changes within v0.2, revision of 2026-10-11** (all additive; each an
independent unit, gate items 2f–2k below):

- Effect steps: a step certificate for an effect step is issued only when
  an `allow` authorization evidence for the same action precedes it in the
  chain (2f); the authority chains policy-decision records signed by a
  policy authority (2f) and issues completion evidence (2i).
- Approvals: authorization evidence whose `approval_ref` fails B11 or B15 is
  not chained (2g).
- Grants and children: `task_grant_commitment` is copied and checked for
  agreement across the run; `children[]` is copied to the manifest (2h).
- Attempts: a certificate for attempt *n*+1 requires attempt *n*'s completion
  to be `failed` or `reconciled` (2i).
- Hosted methods: ND1 with `method.kind: hosted` only for an entered
  configuration record; ND0 never (2j).
- Claims: `claims[]` is copied verbatim and schema-validated; the authority
  does not check reference integrity (2k).
- Run closure writes `outcome`, `termination`, per-step `via`, `children[]`
  and `completion: none` entries.
- Trust bundle `dec-trust/0.2` gains two optional classes, `approvers[]`
  and `policy_authorities[]`.

In every case the authority withholds a *certificate*, never the step.

## What the authority is

The **issuing authority** is the operator-side component that turns step
executions into certificates. It has exactly three responsibilities:

1. **Key custody & lifecycle.** Hold signing keys behind a provider interface;
   rotate and revoke without breaking historical verification.
2. **Policy gate at issuance.** Refuse to sign certificates that should never
   exist. The paper's rule — *an ND0 claim is only accepted for methods from a
   restricted deterministic runtime* — is enforced here, at birth, not merely
   re-checked by verifiers. As of v0.2 the same gate enforces the flow
   binding: a certificate that claims to be a declared step must match that
   step's declaration (method digest, nondeterminism class), or it is not
   born.
3. **Trust distribution.** Publish the material verifiers need (a trust
   bundle), with validity windows and revocation status — and, as of v0.2,
   where to resolve the flows that certificates bind to.

Everything else — accreditation of issuers, countersigned bundles,
transparency-log operation — is a layer above (see *Out of scope*).

## Key lifecycle

- **Provider interface.** `KeyProvider` exposes `key_id`, `sign(bytes)`, and
  `public_pem()`. The reference ships `FileKeyProvider` (private keys as
  `0600` files in a `0700` state directory — **development grade, never
  committed**; the repo `.gitignore` excludes `*.key` and `.dec-authority/`).
  Production custody belongs in a KMS/HSM implementing the same interface;
  v0.1 pinned `Ed25519` (the schema's `signature.alg` is a const) and v0.2
  keeps the pin, so the KMS must offer Ed25519 signing — algorithm agility is
  a deliberate deferral.
- **Identity.** `issuer.id` is a DNS-style name (`operator.example`);
  `key_id` follows `k-YYYY-MM[-n]`.
- **Rotation** creates a new active key and marks the predecessor `retired`
  with a `not_after` timestamp. Retired keys still verify certificates whose
  `issued_at` falls inside their validity window — history keeps verifying.
- **Revocation** marks a key `revoked`. Verifiers MUST fail any certificate
  signed by a revoked key regardless of timestamps: revocation is the
  operator's statement that the key's signatures can no longer be trusted at
  all (compromise), which is deliberately stronger than retirement.

## Policy gate at issuance

Before signing, the authority MUST:

1. Assemble the full certificate (chain `position`/`prev` computed by the
   authority from its own record of the run — callers cannot fabricate
   ordering) and schema-validate it.
2. Enforce level rules: `environment.model` present for ND1–ND3; **ND0 only
   for methods whose digest is registered** in the method registry with a
   `det-runtime-*` profile.
   - **2b. Flow binding (v0.2).** When the request carries `subject.flow`,
     set `subject.step_id` from `subject.flow.step` (refuse if the caller
     supplied a different `step_id`), then resolve `flow.id@flow.version`
     from the configured flow registry; refuse with reason `flow-not-found`
     if the flow version or the step does not exist, so the runtime can
     re-issue the step *unbound* rather than mislabel it.
   - **2c. Method digest (binding B5).** For a bound step claiming ND0 or
     ND1, refuse unless `method.digest` equals the declared step's
     `method.digest`. (An ND0/ND1 declaration without a digest cannot exist:
     `flow.spec/v0.2` requires it, and the companion validator's DG10 rule
     rejects the flow.) A declared step that carries a `method.digest`
     without an `nd_class` still requires equality.
   - **2d. Class rule.** When the declared step carries `nd_class`: refuse a
     requested class *more* deterministic than declared; accept a class
     *less* deterministic than declared and record a `class_downgrade` note
     `{run_id, step_id, declared, issued, reason}` in the issuance log. A
     step whose flow declaration carries no `nd_class` is unconstrained by
     the declaration: any class may be issued, subject only to the level
     rules of item 2, and the certificate's class is the only class of
     record.
   - **2e. Trace binding.** When the request carries `trace_id`, copy it
     into `subject.trace_id`; set `subject.run_id` to it unless the caller
     declared an explicit run id, in which case record both. The authority
     cannot confirm the trace id against the trace store and does not
     pretend to: the binding is the operator's assertion, checked for
     consistency (spec 01 FB1–FB4), not proven.
   - **2f. Effect steps need authorization (revision 2026-10-11).** When the
     step is an effect step (declared `effect: true` in the resolved flow,
     or `effect=True` from the adapter), refuse the step certificate unless
     the chain holds, for the same `idempotency_key_commitment` and
     `attempt_id`, an authorization evidence with `decision: allow` whose
     `intended_inputs.commitment` equals the requested `inputs.commitment`;
     reason `effect-without-authorization`. A `deny` in the chain is
     evidence and is left in the chain; it never authorizes. The
     authorization evidence itself is chained by this authority (chain
     fields computed here, as for every member) and signed by a **policy
     authority** key: in the reference implementation the policy authority
     is a second key held by the same process, and in a separated
     deployment the authority forwards the assembled, unsigned record to the
     policy authority for signature and chains the signed result. The
     authority records *that* a decision was obtained and what it was; it
     neither makes the decision nor records how it was made. The authority
     withholds a *certificate*, never the step: a step that ran without
     authorization evidence is recorded as divergent
     (`effect-without-authorization`) by the verifier, not prevented.
   - **2g. Approvals (revision 2026-10-11).** Before chaining authorization
     evidence that carries `approval_ref`, resolve the referenced
     `human_approval` attestation, verify it against an `approvers[]` key
     and its validity window at the time of the decision (else reason
     `authorization-expired`), and refuse to chain the record — reason
     `sod-violation` or `approval-payload-mismatch` — when the approver key
     id equals the key
     that will issue the step certificate or any `method_correctness`
     attester for the method (B11), or when the approval's
     `intended_action.commitment` differs from the requested
     `inputs.commitment` (B15). An approval is validated as an input to the
     decision record; it is never accepted in place of one.
   - **2h. Grants and children (revision 2026-10-11).** Copy
     `task_grant_commitment` into `subject`; refuse a step certificate or
     authorization evidence whose value differs from the run's (reason
     `grant`); copy `children[]` from the request and carry the entries to
     the manifest at closure. The authority does not see grant contents and
     does not check scope containment — that is the grant issuer's job.
   - **2i. Completion and attempts (revision 2026-10-11).** After an effect
     step, issue completion evidence from the hosting component's report
     with `status ∈ {completed, failed, unknown}`; on a later query by the
     same key, issue `status: reconciled`. Refuse a step certificate for
     `attempt_id` *n*+1 unless the chain holds attempt *n*'s completion with
     `status ∈ {failed, reconciled}` (reason `retry-without-reconciliation`);
     refuse an attempt beyond the declared `attempts.max` (reason
     `attempts-exceeded`, so the runtime follows the declared `on_exceed`).
   - **2j. Hosted methods (revision 2026-10-11).** For `method.kind:
     hosted`, accept class ND1 only when `method.digest` is entered in the
     digest map of item 2 with profile `hosted`, require `evidence.type:
     configuration_record` with `replay: none`, and refuse ND0 outright.
   - **2k. Claims (revision 2026-10-11).** Copy `claims[]` verbatim after
     schema validation. Reference integrity (spec 01, step 1c) is the
     verifier's check, by design: a step that made a claim its chain does
     not support is a step that ran and said so, and the certificate
     recording that is evidence the verifier should find wanting, not a
     certificate that should never have been born.
3. Refuse otherwise — with a reason, so the calling runtime can degrade the
   claim (e.g., issue as ND2-attested, or issue unbound) rather than fail the
   step.

The **method registry** is a Git-authoritative map
`{"sha256:<digest>": {"profile": "det-runtime-profile-1", "ref": "..."}}` —
the digest of the reviewed artifact, not its name, is the key. Registering a
method is the review event; the authority merely enforces its outcome.

The **flow registry** (v0.2) is, likewise, a Git-authoritative set of
`flow.spec` documents — in the reference, a directory of `*.flow.yaml`
resolved by `metadata.id` and `metadata.version` (`--flow-registry <dir>`).
Declaring a flow is the review event; the authority enforces that a
certificate claiming to be one of its steps matches the declaration. The
authority never writes to either registry.

On run closure the authority builds the run certificate from its own chain
state: `manifest.steps[]` in chain order with `flow_step` copied from each
bound step certificate; `subject.flow {id, version}` and `subject.trace_id`
copied from the step certificates (refuse closure if bound step certificates
disagree on either — a run binds to one flow version and one trace).

At closure the authority also writes, as of revision 2026-10-11 and each
independently: `manifest.outcome` and `manifest.termination` as reported by
the runtime (`outcome` must be a declared outcome of the resolved flow —
refuse closure otherwise, reason `outcome-undeclared`), together with
`manifest.terminated_at`, the RFC 3339 instant at which the termination state
was reached, taken from the runtime's report or, failing that, the
authority's own clock at closure (a verifier that finds it absent uses the
run certificate's `issued_at` instead, so the authority should write it
whenever the two would differ — above all for a cancelled run with
children); per-step `via` from
the runtime's report of the edge each step was reached by; `children[]`
aggregated from the spawning step certificates; and, for every effect step
whose chain has no completion evidence, either a `status: unknown`
completion (when the runtime reports an ambiguous result) or
`completion: {status: none, reason}` on the manifest entry — the run is
never closed silently over a missing completion. The authority records what
the runtime reports about outcome, termination and edges; it does not judge
whether the run should have degraded, retried or stopped.

## Trust bundle (`dec-trust/0.2`)

```json
{
  "format": "dec-trust/0.2",
  "issuer": { "id": "operator.example" },
  "keys": [
    { "key_id": "k-2026-07", "alg": "Ed25519",
      "public_key_pem": "-----BEGIN PUBLIC KEY-----…",
      "not_before": "2026-07-01T00:00:00Z",
      "not_after":  "2026-07-19T00:00:00Z",
      "status": "retired" },
    { "key_id": "k-2026-10", "alg": "Ed25519",
      "public_key_pem": "…", "not_before": "2026-10-10T00:00:00Z",
      "status": "active" }
  ],
  "flow_registries": [
    { "id": "flows.operator.example",
      "ref": "flows/",
      "public_key_pem": "…" }
  ],
  "approvers": [
    { "id": "approver:a.example", "key_id": "a-2026-10", "alg": "Ed25519",
      "public_key_pem": "…", "not_before": "2026-10-11T00:00:00Z",
      "status": "active" }
  ],
  "policy_authorities": [
    { "id": "policy.operator.example", "key_id": "p-2026-10", "alg": "Ed25519",
      "public_key_pem": "…", "not_before": "2026-10-11T00:00:00Z",
      "status": "active" }
  ]
}
```

`approvers[]` and `policy_authorities[]` (revision 2026-10-11) are optional
classes with the same entry shape, status values and validity-window
semantics as `keys[]`, each an independent addition. An `approvers[]` key
verifies `human_approval` attestations and nothing else; a
`policy_authorities[]` key verifies authorization evidence and nothing
else; a `keys[]` key verifies step certificates, completion evidence and
run certificates. The classes are disjoint by key id, which is what makes
the separation-of-duties rule B11 checkable: a verifier that finds an
approval's `key_id` among `keys[]` reports `sod-violation` without further
inquiry. Publishing a policy authority's key says who signed a decision
record, not how the decision was reached. A bundle without these classes
is still a `dec-trust/0.2` bundle; a verifier that meets an approval or an
authorization evidence with no matching class reports the signature as
unverifiable, never as verified.

`flow_registries[]` is optional. Each entry names a registry (`id`), where to
resolve it (`ref`: a repo-root-relative path or a URL), and optionally the
registry's signing key (`public_key_pem`). The key is a slot for the
flow-registry countersignature of paper §6.3 — a signed index of flow
digests, or a countersignature of individual bindings — whose format is
**not specified in v0.2**; a verifier that holds the key but no signed
material treats the registry content as unauthenticated and says so. A
`dec-trust/0.1` bundle is a `dec-trust/0.2` bundle without
`flow_registries[]`; verifiers accept both.

Distribution is Git-authoritative (the bundle lives in a repo; commit history
is its integrity story). Countersigning bundles — an accreditor vouching for
an issuer's keys — is the accreditation layer and is out of scope for v0.1
and v0.2; the format leaves room for a detached signature alongside the
bundle.

**Verifier contract** (implemented in `verify_dec.py --trust-bundle`):
resolve `(issuer.id, key_id)`; unknown key → fail; `revoked` → fail;
otherwise `issued_at` must fall within `[not_before, not_after]` → else fail;
then standard signature verification with the resolved key. As of v0.2:
when a certificate carries `subject.flow` and the bundle (or
`--flow-registry`) names a registry, resolve the flow and apply spec 01
FB4; when no registry is reachable, report FB4 as *unchecked*. The flow
check sits beside the key check and never upgrades a failed signature.
As of revision 2026-10-11: resolve an authorization evidence's issuer in
`policy_authorities[]` and a `human_approval`'s issuer in `approvers[]`
(spec 01, step 1d); with `--runs-dir <dir>`, load child run certificates by
`run_id` for the cancellation check (B14); with `--disclosure`, check
path-level claims (step 1c). Each check reports *unchecked* when its input
is absent, and none of them upgrades a failed signature.

## Deployment shapes

| Shape | Key custody | Trust boundary | When |
|---|---|---|---|
| **Embedded library** | KMS client in-process | agent process = signer | simplest; small agents |
| **Sidecar / service** | keys never in agent process; agent submits unsigned bodies over mTLS, authority applies the policy gate and signs | agent compromise ≠ signing compromise | recommended default |
| **TEE-hosted** | keys sealed to attested code | hardening rung 2 of the paper's ladder | adversarial-operator postures |

In every shape the flow registry is read-only input to the gate, resolved
from the same Git-authoritative source the flow's owners review; the
authority's view of "the declaration in force" is a commit, which the
issuance log records.

## Out of scope (v0.1), stated

Issuer accreditation (who certifies the certifiers), countersigned trust
bundles, transparency-log write path (the run certificate already carries the
`transparency_log` field as the integration point), network-service hardening
for the sidecar shape, and non-Ed25519 algorithms.

## Out of scope (v0.2), in addition

Flow-registry countersignature and signed registry indexes (the trust bundle
carries the key slot; the format is unspecified); pre-execution plan
verification (the gate checks that a step *matches* its declaration, not
that the plan should run); and authority-side conformance evaluation (the
authority records the realized DAG; reading it against the declaration is
the verifier's, or the platform's, job — paper §6.4).

## Out of scope (revision 2026-10-11), in addition

The policy decision itself — how `allow` or `deny` is reached, what a
policy artifact contains, what `limits` means — is not described anywhere in
this specification; the authority chains a signed record that a decision was
obtained. Refusing a step *before it executes* is not a function of this
authority in any revision: it withholds certificates. Verification of grant
scope (what a `task_grant_commitment` permitted) is the grant issuer's.
Compensation of a completed effect is not declared, issued or checked here.
