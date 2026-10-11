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
  ]
}
```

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
