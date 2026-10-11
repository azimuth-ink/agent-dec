# agent-dec — Deterministic Execution Certificates for LLM Agents

*Working name; open specification, v0.2 draft.*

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
- **Certificates can bind to a declared flow and a trace** (v0.2) — an
  optional `subject.flow {id, version, step}` ties a step certificate to a
  step of a `flow.spec` descriptor (the companion
  [Polydiagram](https://github.com/azimuth-ink/polydiagram) specification);
  `subject.trace_id` ties the run to its OpenTelemetry trace and `run_id`
  defaults to it. The run certificate's manifest is then the *realized* step
  DAG, and a verifier holding the declared flow can read it as
  **convergent | divergent | absent** — a statement about which steps ran,
  reported beside the evidence verdict and never upgrading it.

The claim a DEC lets an operator make: not *"the model followed the rules"*
but *"here is the proof of what executed."* Full argument:
[`paper/deterministic-execution-certificates-preprint.md`](paper/deterministic-execution-certificates-preprint.md)
(v0.2). Companion publications sharing the terminology, the telemetry
attribute namespace and the `quote-issue` running example: *The Polymorphic
Diagram* (DOI [10.5281/zenodo.21524592](https://doi.org/10.5281/zenodo.21524592))
and *Flow-Based Telemetry Coverage* (DOI
[10.5281/zenodo.21415947](https://doi.org/10.5281/zenodo.21415947)).

## Try it — verify the committed examples

The repository ships **two real signed runs**, both signed with one ephemeral
key that was then discarded — the examples are verifiable, not re-signable,
which is the point — plus the issuer public key, method artifacts, and
disclosure files (payload + salt) that let commitments open and ND0 steps
replay.

```bash
pip install jsonschema cryptography pyyaml rfc8785      # or: pip install -r requirements-dev.txt

# 1. the canonical signed example: the three-step cargo-load-margin run, no flow binding
python3 tools/verify_dec.py
#   verified-replayed  s1  class=ND0  method=methods/cargo-load-margin@2.3.1
#   verified-attested  s2  class=ND2  method=prompts/load-limit-explainer@1.2.0
#   verified-replayed  s3  class=ND0  method=methods/kg-to-lb@1.0.0
# flow binding (step 1b): no subject.flow on any certificate (unbound run; step 1b not applicable)
# RUN VERDICT: verified — run r-…, 3 steps, chain intact, all signatures valid

# 2. the flow-bound example: quote-issue@2.0.0, six steps, run_id == trace_id
python3 tools/verify_dec.py --dir examples/flow-bound
#   ... flow binding (step 1b): internal FB1-FB3 passed; registry half FB4 UNCHECKED (...)

# 2b. the same, with the flow registry: FB4 checked, conformance reading printed after the verdict
python3 tools/verify_dec.py --dir examples/flow-bound --flow-registry examples/flow-bound/flows
#   verified-replayed  s4  class=ND0  method=methods/limits-check@3.1.0  flow=quote-issue@2.0.0/s4
#   verified-attested  s5  class=ND2  method=prompts/quote-document@1.0.0  flow=quote-issue@2.0.0/s5
#   ...
# flow binding (step 1b): internal FB1-FB3 passed; registry half FB4 passed against examples/flow-bound/flows
# RUN VERDICT: verified — run 2b21…, 6 steps, chain intact, all signatures valid
# CONFORMANCE READING (binding B6; reported apart from the evidence verdict, which it never changes)
#   realized: s1 s2 s3 s4 s5 s6
#   reading:  convergent

# 3. the negative example: s4 bound to flow.step s3 — exactly one finding, flow-binding-mismatch
python3 tools/verify_dec.py --dir examples/flow-bound/negative --flow-registry examples/flow-bound/flows   # exit 1
```

Change any byte of a certificate's content — anything but the whitespace the
files are pretty-printed with — and verification fails (CI flips bytes in
every committed certificate and asserts exactly that). CI re-runs all of the
above on every commit, so the green check *is* a continuously re-validated
certificate chain. To mint fresh examples (new ephemeral key, both runs and
the negative example in one pass): `python3 tools/make_example.py`. Never
edit a `.dec.json` by hand.

### The flow-bound example and its runtime-assigned classes

`examples/flow-bound/flows/quote-issue.flow.yaml` is the canonical
`quote-issue@2.0.0` descriptor, byte-identical to the one in the companion
papers and repositories. It declares a nondeterminism class for **two** steps
only: s4 (`risk.limits-check`, ND0, with the method digest of
`examples/methods/limits-check-3.1.0.json`) and s5 (`docs.render`, ND2). The
signed run binds all six steps:

| Step | Declared `nd_class` | Issued `class` | Source of the class |
|---|---|---|---|
| s1 request normalization | — | ND0 | **runtime-assigned** at issuance (`methods/request-normalize` 1.0.0) |
| s2 session-policy evaluation | — | ND0 | **runtime-assigned** (`methods/session-policy` 1.0.0) |
| s3 rate-card pricing | — | ND0 | **runtime-assigned** (`methods/rate-card-price` 1.0.0) |
| s4 limits check | ND0 | ND0 | declared; the digest was checked against the flow at issuance (binding B5) |
| s5 quote document | ND2 | ND2 | declared; attested (conformance report), never certified |
| s6 notification envelope | — | ND0 | **runtime-assigned** (`methods/notification-envelope` 1.0.0) |

A step whose declaration carries no `nd_class` is unconstrained by the flow:
the issuing policy assigns its class from what the component asserts and the
level rules allow, and the certificate's class is the only class of record.
Another runtime could issue s3 as ND1 or s6 as ND2 without any
declaration-side finding (the authority demo does exactly that for s3). For
s4 and s5 the declaration binds: a more deterministic class than declared is
refused at issuance and is `flow-binding-mismatch` at verification; a less
deterministic class is accepted and recorded as `class_downgrade`.

### `--flow-registry` and the conformance reading

`--flow-registry DIR` (repeatable) points the verifier at a directory of
`*.flow.yaml` documents, resolved by `metadata.id` and `metadata.version`.
With it, step 1b's registry half (FB4) runs: the flow and step must exist,
a declared `method.digest` must equal the certificate's, and the issued class
may not be more deterministic than a declared `nd_class`. Without it, that
half is reported **UNCHECKED** — never as passed. A `dec-trust/0.2` bundle
may name registries (`flow_registries[]`) instead; local `ref`s are resolved
relative to the bundle.

When the run certificate's flow resolves, the verifier prints the
**conformance reading** after the evidence verdict, under its own heading:
`convergent`, `divergent(off-plan / repeat / order / loop-exceeded …)`,
`absent(declared-not-run …)`, or `failed-run(…)` when a `loop` step exceeded
a `bound` with `on_exceed: fail`. It is a statement about the *shape* of what
ran, with evidence; it never changes the evidence verdict or exit code 1.
`--require-convergent` makes a non-convergent reading exit 2 for CI gates.
The negative example reads `divergent(repeat: s3 …)` with `s4` absent — and
fails on evidence for the binding lie, independently.

## Issuing authority (reference)

`tools/dec_authority.py` is the operator-side reference authority
(spec: `spec/02-issuing-authority.md`): key lifecycle behind a provider
interface (init / rotate / revoke; file-backed keys are development grade —
production custody belongs in a KMS/HSM), a Git-distributable **trust bundle**
(`dec-trust/0.2`, with optional `flow_registries[]`; `dec-trust/0.1` still
accepted), and the **issuance-time policy gate**: an ND0 claim is refused
unless the method digest is registered to a deterministic-runtime profile,
and — as of v0.2 — a request bound to a declared flow step is refused when
the flow or step does not exist (`flow-not-found`), when a declared
`method.digest` differs (`method-digest`, binding B5), or when the class is
more deterministic than declared (`class-upgrade`); a less deterministic class
is accepted with a `class_downgrade` note in the issuance log. Certificates
that shouldn't exist are never born. The verifier accepts `--trust-bundle`
and enforces key status and validity windows (revoked ⇒ always fail; retired
⇒ valid only inside its window).

```bash
python3 tools/dec_authority.py init --dir .dec-authority --issuer-id you.example
python3 tools/dec_authority.py register-flows --dir .dec-authority --id flows.you.example --ref flows/
python3 tools/authority_demo.py   # issue → rotate → revoke, plus every v0.2 refusal; CI-enforced
```

Architecture documentation — components, the issuance and verification
interactions, key-lifecycle states, chain structure — lives in
[`docs/architecture.md`](docs/architecture.md). The component topology and
the two interactions are governed `diagram.spec/v0.2` documents
([`docs/diagrams/`](docs/diagrams/): `dec-components.topology.yaml`,
`dec-issuance.interaction.yaml`, `dec-verification.interaction.yaml`),
validated in CI by the companion Polydiagram validator vendored at a pinned
commit (`docs/diagrams/SOURCE`, checked for drift). The interaction documents
replace the v0.1 Mermaid sequence diagrams.

## Repository layout

```
paper/               preprint v0.2 (CC0 1.0, defensive publication) + figures
spec/                certificate format + issuing authority specs (v0.2), JSON Schema (2020-12)
docs/                architecture (prose + message tables) + governed topology and interaction documents
docs/diagrams/       *.topology.yaml, *.interaction.yaml, vendored schemas/ + SOURCE
examples/            cargo-load-margin run (canonical signed example), issuer pubkey, methods, disclosure files
examples/flow-bound/ quote-issue@2.0.0 run (flow-bound), flows/ (the canonical descriptor), negative/
tools/               generator, verifier, authority, authority demo, topology check; vendor/ (polydiagram validator)
tests/               pytest suite (schema, JCS, step 1b, conformance, authority gate, byte-flip, packaging)
```

## Versioning

Three tracks, stated once. **Paper** versions (v0.x) describe the design.
**Specification** versions are normative and are what artifacts declare:
`dec_version` in certificates and `dec-trust/0.x` in trust bundles; the spec
documents in `spec/` carry them. **Software** releases (`CITATION.cff`,
`pyproject.toml`, git tags) follow semantic versioning independently and
declare which specification version they implement: release 0.2.0 implements
DEC v0.2 and accepts v0.1 certificates and bundles with a warning. As of
0.2.0 canonicalization is **RFC 8785 via the `rfc8785` library** in the
verifier, the authority and the generator; the v0.1 tooling's JCS-compatible
subset is retired and recorded, with its caveat, in `CHANGELOG.md`. See
`MIGRATION.md` for moving a v0.1 artifact to v0.2.

## Status & scope

v0.2: format and schema with the optional flow and trace bindings, two signed
examples and a negative example, offline verifier (structural, flow binding,
chain, signatures, disclosure, ND0 bit-replay in a bundled mini det-runtime,
conformance reading), issuing authority with the flow-aware policy gate and
`dec-trust/0.2`. Specified but not shipped (contributions invited):
transparency-log anchoring, TEE issuance profile, W3C VC envelope,
agent-framework adapters, the flow-registry countersignature (the bundle
carries the key slot), pre-execution plan verification. Limits are stated
plainly in paper §8 — a DEC certifies *execution*, never method correctness;
generative steps are attested, never certified; the flow binding is the
operator's assertion, checked for consistency, not proven; conformance is
not authorization.

## License

Code and schemas: Apache-2.0 (see `LICENSE`). Paper (`paper/`) and
specification prose (`spec/*.md`): **CC0 1.0** — the paper is deposited on
Zenodo as a defensive publication (prior art).

## Citing

See `CITATION.cff`. A Zenodo DOI is minted per tagged release; the concept DOI
above always resolves to the latest version.
