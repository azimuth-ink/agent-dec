# DEC Issuing Authority v0.1 (reference)

Companion to [`01-certificate-format.md`](01-certificate-format.md). Reference
implementation: [`tools/dec_authority.py`](../tools/dec_authority.py), exercised
end-to-end (issue → verify → rotate → revoke) by
[`tools/authority_demo.py`](../tools/authority_demo.py) in CI.

## What the authority is

The **issuing authority** is the operator-side component that turns step
executions into certificates. It has exactly three responsibilities:

1. **Key custody & lifecycle.** Hold signing keys behind a provider interface;
   rotate and revoke without breaking historical verification.
2. **Policy gate at issuance.** Refuse to sign certificates that should never
   exist. The paper's rule — *an ND0 claim is only accepted for methods from a
   restricted deterministic runtime* — is enforced here, at birth, not merely
   re-checked by verifiers.
3. **Trust distribution.** Publish the material verifiers need (a trust
   bundle), with validity windows and revocation status.

Everything else — accreditation of issuers, countersigned bundles,
transparency-log operation — is a layer above (see *Out of scope*).

## Key lifecycle

- **Provider interface.** `KeyProvider` exposes `key_id`, `sign(bytes)`, and
  `public_pem()`. The reference ships `FileKeyProvider` (private keys as
  `0600` files in a `0700` state directory — **development grade, never
  committed**; the repo `.gitignore` excludes `*.key` and `.dec-authority/`).
  Production custody belongs in a KMS/HSM implementing the same interface;
  v0.1 pins `Ed25519` (the schema's `signature.alg` is a const), so the KMS
  must offer Ed25519 signing — algorithm agility is a deliberate deferral.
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
3. Refuse otherwise — with a reason, so the calling runtime can degrade the
   claim (e.g., issue as ND2-attested) rather than fail the step.

The **method registry** is a Git-authoritative map
`{"sha256:<digest>": {"profile": "det-runtime-profile-1", "ref": "..."}}` —
the digest of the reviewed artifact, not its name, is the key. Registering a
method is the review event; the authority merely enforces its outcome.

## Trust bundle (`dec-trust/0.1`)

```json
{
  "format": "dec-trust/0.1",
  "issuer": { "id": "operator.example" },
  "keys": [
    { "key_id": "k-2026-07", "alg": "Ed25519",
      "public_key_pem": "-----BEGIN PUBLIC KEY-----…",
      "not_before": "2026-07-01T00:00:00Z",
      "not_after":  "2026-07-19T00:00:00Z",
      "status": "retired" },
    { "key_id": "k-2026-07-2", "alg": "Ed25519",
      "public_key_pem": "…", "not_before": "2026-07-19T00:00:00Z",
      "status": "active" }
  ]
}
```

Distribution is Git-authoritative (the bundle lives in a repo; commit history
is its integrity story). Countersigning bundles — an accreditor vouching for
an issuer's keys — is the accreditation layer and is out of scope for v0.1;
the format leaves room for a detached signature alongside the bundle.

**Verifier contract** (implemented in `verify_dec.py --trust-bundle`):
resolve `(issuer.id, key_id)`; unknown key → fail; `revoked` → fail;
otherwise `issued_at` must fall within `[not_before, not_after]` → else fail;
then standard signature verification with the resolved key.

## Deployment shapes

| Shape | Key custody | Trust boundary | When |
|---|---|---|---|
| **Embedded library** | KMS client in-process | agent process = signer | simplest; small agents |
| **Sidecar / service** | keys never in agent process; agent submits unsigned bodies over mTLS, authority applies the policy gate and signs | agent compromise ≠ signing compromise | recommended default |
| **TEE-hosted** | keys sealed to attested code | hardening rung 2 of the paper's ladder | adversarial-operator postures |

## Out of scope (v0.1), stated

Issuer accreditation (who certifies the certifiers), countersigned trust
bundles, transparency-log write path (the run certificate already carries the
`transparency_log` field as the integration point), network-service hardening
for the sidecar shape, and non-Ed25519 algorithms.
