# Contributing

High-value contributions for v0.x:

1. **Adversarial review** of the format and verifier — break the chain,
   forge a verdict, find canonicalization gaps (full RFC 8785 conformance
   is a known TODO over the reference subset).
2. **Framework adapters** — the step-boundary wrapper for popular agent
   frameworks (the wrapper contract is spec/01-certificate-format.md §Adapters).
3. **Hardening profiles** — transparency-log anchoring, TEE issuance,
   source-countersigned input commitments.

Rules: format changes bump `dec_version`; `tools/verify_dec.py` must pass on
the committed example in CI at all times; every evidence type addition needs
a documented verifier behavior.
