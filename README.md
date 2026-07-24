# agent-dec — Deterministic Execution Certificates for LLM Agents

*Working name; open specification, v0.1 draft.*

[![validate](https://github.com/azimuth-ink/agent-dec/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/azimuth-ink/agent-dec/actions/workflows/validate.yml)
[![code: Apache-2.0](https://img.shields.io/badge/code-Apache--2.0-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.21524087.svg)](https://doi.org/10.5281/zenodo.21524087)

A **Deterministic Execution Certificate (DEC)** is a signed, hash-chained,
per-step evidence artifact for hybrid LLM-agent workflows. Steps are
classified ND0 (deterministic) → ND3 (open generation):

- **ND0/ND1 steps get replayable certificates** — salted commitments to inputs
  and outputs, the exact versioned method by digest, and a replay recipe. A
  verifier can re-execute and confirm bit-for-bit.
- **ND2/ND3 steps get bounded-nondeterminism attestations** — full generation
  configuration provenance, the behavioral contract held, and stability
  statistics from repeated conformance probes. Honest evidence of what can be
  evidenced; never a false claim of determinism.
- **Everything chains** — step certificates hash-chain into a signed run
  certificate, so the certified/attested boundary and the step sequence are
  tamper-evident.

The claim a DEC lets an operator make: not *"the model followed the rules"*
but *"here is the proof of what executed."* Full argument:
[`paper/deterministic-execution-certificates-preprint.md`](paper/deterministic-execution-certificates-preprint.md).

## Try it — verify the committed example

The repository ships a **real signed three-step run** (ND0 limit
calculation → ND2 constrained explanation → ND0 unit conversion), its
issuer public key, method artifacts, and disclosure files. The signing key
was ephemeral and discarded; the example is verifiable, not re-signable —
which is the point.

```bash
pip install jsonschema cryptography
python3 tools/verify_dec.py
#   verified-replayed  s1  class=ND0 ...
#   verified-attested  s2  class=ND2 ...
#   verified-replayed  s3  class=ND0 ...
# RUN VERDICT: verified — chain intact, all signatures valid
```

Tamper with any byte of any certificate and verification fails. CI re-runs
this on every commit, so the green check *is* a continuously re-validated
certificate chain. To mint a fresh example (new ephemeral key):
`python3 tools/make_example.py`.

## Issuing authority (reference)

`tools/dec_authority.py` is the operator-side reference authority
(spec: `spec/02-issuing-authority.md`): key lifecycle behind a provider
interface (init / rotate / revoke; file-backed keys are development grade —
production custody belongs in a KMS/HSM), a Git-distributable **trust bundle**
(`dec-trust/0.1`), and the **issuance-time policy gate** — an ND0 claim is
refused unless the method digest is registered to a deterministic-runtime
profile, so certificates that shouldn't exist are never born. The verifier
accepts `--trust-bundle` and enforces key status and validity windows
(revoked ⇒ always fail; retired ⇒ valid only inside its window).

```bash
python3 tools/dec_authority.py init --dir .dec-authority --issuer-id you.example
python3 tools/authority_demo.py   # full lifecycle: issue → rotate → revoke, CI-enforced
```

Architecture documentation — components, issuance/verification sequences,
key-lifecycle states, chain structure — lives in [`docs/architecture.md`](docs/architecture.md);
the component topology is a governed `diagram.spec/v0.1` document
([`docs/diagrams/`](docs/diagrams/)), CI-validated.

## Repository layout

```
paper/     preprint (CC0 1.0, defensive publication) + figures
spec/      certificate format + issuing authority specs, JSON Schema (2020-12)
docs/      architecture (sequence/lifecycle diagrams) + governed component topology
examples/  signed example run, issuer pubkey, methods, disclosure files
tools/     example generator + reference verifier
```

## Status & scope

v0.1: format, schema, signed example, offline verifier (structural, chain,
signatures, disclosure, ND0 bit-replay in a bundled mini det-runtime).
Specified but not shipped (contributions invited): transparency-log
anchoring, TEE issuance profile, W3C VC envelope, agent-framework adapters.
Limits are stated plainly in paper §8 — a DEC certifies *execution*, never
method correctness, and generative steps are attested, never certified.

## License

Code and schemas: Apache-2.0 (see `LICENSE`). Paper (`paper/`) and
specification prose (`spec/*.md`): **CC0 1.0** — the paper is deposited on
Zenodo as a defensive publication (prior art).

## Citing

See `CITATION.cff`. A Zenodo DOI is minted per tagged release.
