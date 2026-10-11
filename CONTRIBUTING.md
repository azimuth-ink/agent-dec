# Contributing

High-value contributions for v0.x:

1. **Adversarial review** of the format and verifier — break the chain,
   forge a verdict, forge a flow binding the verifier does not catch
   (canonicalization is RFC 8785 via library as of 0.2.0; the v0.1 subset
   is retired, see CHANGELOG).
2. **Framework adapters** — the step-boundary wrapper for popular agent
   frameworks (the wrapper contract is spec/01-certificate-format.md §Adapters).
3. **Hardening profiles** — transparency-log anchoring, TEE issuance,
   source-countersigned input commitments.

Rules: format changes bump `dec_version`; `tools/verify_dec.py` must pass on
both committed examples in CI at all times (and fail the negative example for
exactly its stated reason); signed examples are regenerated with
`tools/make_example.py`, never hand-edited; every evidence type addition needs
a documented verifier behavior; every new verifier finding needs a passing and
a failing example. Run `python3 -m pytest -q` before opening a PR.
