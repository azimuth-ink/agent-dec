# ADR-0004 — Keys stay file-grade; `KeyProvider` is the seam

**Status:** accepted (2026-10-31; session S4, software 0.3.0-dev)

## Context

The reference authority holds Ed25519 keys as `0600` files
(`FileKeyProvider`), documented as development grade; production custody
belongs in a KMS/HSM. The runtime adapter calls the authority; it never
signs.

## Decision

The adapter touches no private key. `KeyProvider` (`key_id`, `sign`,
`public_pem`) remains the one seam a KMS-backed authority implements; a
KMS provider is S5's deliverable. The README says so.

## Consequences

- Every example and test of the adapter uses ephemeral keys created in a
  temporary directory and discarded; no key is committed (`*.key` and
  `.dec-authority/` are ignored).
- `Recorder.close` writes the trust bundle beside the run so the verifier
  resolves every key class; the bundle carries public halves only.

## Alternatives rejected

- **A KMS provider now**: no AWS to exercise it against here; it would
  ship untested.
- **Key material passed to the adapter**: the adapter would then hold a
  signing capability it has no need for; the authority signs.
