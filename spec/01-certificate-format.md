# DEC Certificate Format v0.1

Normative definition: [`schemas/dec.schema.json`](schemas/dec.schema.json)
(JSON Schema 2020-12, `oneOf` stepCertificate | runCertificate). Full design
rationale: paper §3–§6.

## Canonicalization & digests
- Canonical form: RFC 8785 (JCS). Reference tooling uses a JCS-compatible
  subset (sorted keys, minimal separators, UTF-8) exact for this schema's
  value types; production implementations MUST use full JCS.
- **Signature** = Ed25519 over canonical form *without* `signature`.
- **Certificate digest** = sha256 over canonical form *with* `signature`.
- **Chain**: `chain.prev` of step *n* = digest of signed step *n−1*
  (`"genesis"` at position 1). Run certificate signs the manifest (per-step
  digests) and `head` (final step digest). Fan-out: Merkle node over branch
  heads (profile, v0.2).

## Nondeterminism levels & evidence
| Level | Meaning | Evidence type | Verifier behavior |
|---|---|---|---|
| ND0 | deterministic (restricted runtime) | `replay_recipe` | bit-replay when method+inputs disclosed |
| ND1 | bounded selection | `selection_record` | membership in committed candidate set |
| ND2 | constrained generation | `conformance_report` | validate report provenance + freshness |
| ND3 | open generation | `conformance_report` | same; no output claim evaluated |

`environment.model` (id, version, params) is **required for ND1–ND3** —
enforced by the verifier.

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
It never alters step execution. Reference generator: `tools/make_example.py`.
