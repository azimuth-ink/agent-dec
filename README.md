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
- **Control-plane mechanics** (revision of 2026-10-11 within v0.2) — a step
  may carry a **claims manifest** (`claims[]`: pointers into the chain the
  verifier checks for reference integrity, never for truth); an **effect
  step** (one that sends, writes, pays, deletes) is wrapped by
  **authorization evidence** before it — a policy-decision record signed by a
  policy authority, which may cite a **human approval** signed by an
  approver — and **completion evidence** after it, with idempotency keys,
  attempts and reconciliation recorded; runs carry a **task grant** digest
  and their **children**, so cancellation propagation is checkable; the run
  manifest records **declared degradation** (`via: on_fail`, `outcome`,
  `termination`); a **hosted** method is attested by configuration
  provenance and never replayed. Every field is optional; nothing anywhere
  records how a policy decision is made.

The claim a DEC lets an operator make: not *"the model followed the rules"*
but *"here is the proof of what executed."* Full argument:
[`paper/deterministic-execution-certificates-preprint.md`](paper/deterministic-execution-certificates-preprint.md)
(v0.2). Companion publications sharing the terminology, the telemetry
attribute namespace and the `quote-issue` running example: *The Polymorphic
Diagram* (DOI [10.5281/zenodo.21524592](https://doi.org/10.5281/zenodo.21524592))
and *Flow-Based Telemetry Coverage* (DOI
[10.5281/zenodo.21415947](https://doi.org/10.5281/zenodo.21415947)).

## Try it — verify the committed examples

The repository ships a set of **real signed runs**, signed in one pass with
three ephemeral keys (the issuing authority's, the policy authority's and an
approver's) that were then discarded — the examples are verifiable, not
re-signable, which is the point — plus the trust bundle
(`examples/trust-bundle.json`: `keys[]`, `policy_authorities[]`,
`approvers[]`), the issuer public key, method artifacts and configuration
records, and disclosure files (payload + salt, with per-field salts where a
claim points into a field) that let commitments open and ND0 steps replay.

```bash
pip install jsonschema cryptography pyyaml rfc8785      # or: pip install -r requirements-dev.txt

# 1. the canonical signed example: the three-step cargo-load-margin run, no flow binding
python3 tools/verify_dec.py
#   verified-replayed  s1  class=ND0  method=methods/cargo-load-margin@2.3.1
#   verified-attested  s2  class=ND2  method=prompts/load-limit-explainer@1.2.0
#   verified-replayed  s3  class=ND0  method=methods/kg-to-lb@1.0.0
# flow binding (step 1b): no subject.flow on any certificate (unbound run; step 1b not applicable)
# RUN VERDICT: verified — run r-…, 3 steps, chain intact, all signatures valid

# 2. the flow-bound example: quote-issue@2.1.0, six steps, run_id == trace_id; s6 is an effect step
python3 tools/verify_dec.py --dir examples/flow-bound
#   ... flow binding (step 1b): internal FB1-FB3 passed; registry half FB4 UNCHECKED (...)

# 2b. the same, with the flow registry: FB4 checked, steps 1c/1d checked, conformance reading printed after the verdict
python3 tools/verify_dec.py --dir examples/flow-bound --flow-registry examples/flow-bound/flows
#   verified-replayed  s4  class=ND0  method=methods/limits-check@3.1.0  flow=quote-issue@2.1.0/s4
#   verified-attested  s5  class=ND2  method=prompts/quote-document@1.0.0  flow=quote-issue@2.1.0/s5
#   verified-replayed  s6  class=ND0  method=methods/notification-envelope@1.0.0  flow=quote-issue@2.1.0/s6  attempt=1
#   authorization      s6  decision=allow  attempt=1  authorization-s6.dec.json  policy_version=sha256:…  as_of=…
#   completion         s6  status=completed  attempt=1  completion-s6.dec.json  external_ref committed
# flow binding (step 1b): internal FB1-FB3 passed; registry half FB4 passed against examples/flow-bound/flows
# claims (step 1c): 2 claim(s) on 1 certificate(s): 2 checked, 0 UNCHECKED (path-level without disclosure), 0 finding(s)
# effect evidence (step 1d): (a) authorization checked on 1 effect step(s); freshness (B16) checked against max_decision_age_s 300; ...
# grants and children (step 1d(c)): (c) grant agreement (B13) checked on 7 member(s)
# RUN VERDICT: verified — run 29f4…, 6 steps, chain intact, all signatures valid
# CONFORMANCE READING (binding B6; reported apart from the evidence verdict, which it never changes)
#   realized: s1 s2 s3 s4 s5 s6
#   manifest: outcome: allow  termination: completed at …
#   reading:  convergent

# 3. the negative example: s4 bound to flow.step s3 — exactly one finding, flow-binding-mismatch
python3 tools/verify_dec.py --dir examples/flow-bound/negative --flow-registry examples/flow-bound/flows   # exit 1

# 4. the variants and the negative set of the 2026-10-11 revision (see the example map below)
python3 tools/verify_dec.py --dir examples/flow-bound/variants/s5-degraded --flow-registry examples/flow-bound/flows
#   realized: s1 s2 s3 s4 s5 ->s6 ... degraded: s5 -> s6 (on_fail, latched) ... reading:  convergent
python3 tools/verify_dec.py --dir examples/flow-bound/negative/effect-without-authorization --flow-registry examples/flow-bound/flows   # exit 3
#   FINDING   effect-without-authorization step-s6.dec.json: the nearest preceding decision for s6 (...) is deny, ...; a certificate followed it
#   RUN VERDICT: NOT CLEAN — evidence verified (...); 1 finding(s) from steps 1c/1d: effect-without-authorization
python3 tools/verify_dec.py --dir examples/flow-bound/cancelled/parent --flow-registry examples/flow-bound/flows --runs-dir examples/flow-bound/cancelled
```

Change any byte of a certificate's content — anything but the whitespace the
files are pretty-printed with — and verification fails (CI flips bytes in
every committed certificate and asserts exactly that). CI re-runs all of the
above on every commit, so the green check *is* a continuously re-validated
certificate chain. To mint fresh examples (three new ephemeral keys, every
run, variant and negative in one pass): `python3 tools/make_example.py`.
Never edit a `.dec.json` by hand.

### Example map (paper §7)

| Directory | Unit | What it shows | Verifies as |
|---|---|---|---|
| `examples/` | v0.1/v0.2 | the cargo-load-margin run, no flow binding | clean |
| `examples/hosted/` | D13 | one ND1 step with `method.kind: hosted` — configuration-record digest validated, never replayed | clean |
| `examples/flow-bound/` | all | `quote-issue@2.1.0`: s5 carries the claims manifest, s6 is the authorization → certificate → completion triple, one task grant, manifest `outcome`/`termination`/`via` | clean, convergent |
| `…/variants/s5-degraded/` | D11 | s5 fails; s6 reached via the latched `on_fail` edge (`via: on_fail`) | clean, convergent by declaration |
| `…/variants/s6-reconciled/` | H4 | attempt 1 completes `unknown`, a `reconciled` completion follows, attempt 2 never runs | clean, convergent |
| `…/variants/s6-approval/` | H2 | the authorization cites a `human_approval` (`approvals/<digest>.json`) | clean, convergent |
| `…/cancelled/{parent,child}/` | H3 | s3 spawned a child; both cancelled within `cancel_propagation_s` | clean with `--runs-dir` (B14 checked); UNCHECKED without |
| `…/negative/` | v0.2 | s4 bound to `flow.step: s3` | `flow-binding-mismatch` (exit 1) |
| `…/negative/latched-reentry/` | D11 | re-entry after the latch | divergent reading (exit 2 with `--require-convergent`) |
| `…/negative/claim-commitment-mismatch/` | H5 | wrong commitment on s5's value claim | exactly that finding (exit 3) |
| `…/negative/effect-without-authorization/` | H1 | a `deny` followed by a certificate | exactly that finding |
| `…/negative/sod-violation/` | H2 | approval signed with the certificate's own issuer key | exactly that finding |
| `…/negative/approval-payload-mismatch/` | H2 | the input changed after approval | exactly that finding |
| `…/negative/retry-without-reconciliation/` | H4 | attempt 2 after `unknown` with no reconciliation | exactly that finding |
| `…/negative/cancellation-not-propagated/{parent,child}/` | H3 | the child kept running past the window | exactly that finding (with `--runs-dir`) |

Each variant and negative is generated by its own function in
`tools/make_example.py`, so any unit's artifacts can be dropped without
regenerating the others; every negative is a complete run whose evidence
verifies — the finding is reported beside the verdict, never in place of it.

### The flow-bound example and its runtime-assigned classes

`examples/flow-bound/flows/quote-issue.flow.yaml` is the canonical
`quote-issue@2.1.0` descriptor, byte-identical to the one in the companion
papers and repositories (sha256 `bcbf4315…`). It declares a nondeterminism
class for **two** steps only: s4 (`risk.limits-check`, ND0, with the method
digest of `examples/methods/limits-check-3.1.0.json`) and s5 (`docs.render`,
ND2); it declares s6 an **effect step** (`effect: true`, `attempts: {max: 3,
on_exceed: {outcome: error}}`), degradation edges on s3, s4 and s5, its
`outcomes`, `cancel_propagation_s` and `max_decision_age_s`. The signed run
binds all six steps:

| Step | Declared `nd_class` | Issued `class` | Source of the class |
|---|---|---|---|
| s1 request normalization | — | ND0 | **runtime-assigned** at issuance (`methods/request-normalize` 1.0.0) |
| s2 session-policy evaluation | — | ND0 | **runtime-assigned** (`methods/session-policy` 1.0.0) |
| s3 rate-card pricing | — | ND0 | **runtime-assigned** (`methods/rate-card-price` 1.0.0) |
| s4 limits check | ND0 | ND0 | declared; the digest was checked against the flow at issuance (binding B5) |
| s5 quote document | ND2 | ND2 | declared; attested (conformance report), never certified |
| s6 notification envelope | — | ND0 | **runtime-assigned** (`methods/notification-envelope` 1.0.0); declared `effect: true`, so authorization evidence precedes its certificate and completion evidence follows it |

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
`convergent`, `divergent(off-plan / repeat / order / loop-exceeded /
degradation / latched re-entry / outcome / gate-authority / attempts-exceeded /
cancellation-not-propagated …)`, `absent(declared-not-run …)`, or
`failed-run(…)` when a `loop` step exceeded a `bound` with `on_exceed: fail`.
As of the 2026-10-11 revision the reading honours **declared degradation**
(binding B9): a manifest entry reached `via: on_fail` is convergent iff the
preceding step declares that edge; a run that ends in the outcome a step's
declared edge names took that edge; re-entry after a `latch: true` edge is
divergent; an `outcome` outside the flow's declared (or default) outcomes is
divergent; a recorded `termination` of `cancelled` or `expired` leaves the
unrun steps not absent; attempts of one effect step collapse into one
declared step (`s6×2`). It is a statement about the *shape* of what ran,
with evidence; it never changes the evidence verdict or exit code 1.
`--require-convergent` makes a non-convergent reading exit 2 for CI gates.
The negative example reads `divergent(repeat: s3 …)` with `s4` absent — and
fails on evidence for the binding lie, independently.

### Steps 1c and 1d, findings, and the verifier's inputs

Two verification steps were added in the 2026-10-11 revision. **Step 1c,
reference integrity**, checks every claim of a `claims[]` manifest: the
referenced step exists earlier in the chain and the commitment equals its
committed output — or, for a path-level claim, the disclosed field's
commitment (`sha256(field salt ‖ JCS(field))`, the field's salt coming from
the outputs disclosure file's `fields` map); an undisclosed field is
UNCHECKED, never passed. **Step 1d, effect evidence**, checks, for every
effect step: (a) a preceding `allow` policy-decision record for the same
idempotency key and attempt, with `intended_inputs` equal to the
certificate's inputs commitment, signed by a `policy_authorities[]` key
(`effect-without-authorization`, `authorization-expired`,
`authorization-stale`); (b) a cited `human_approval` — supplied beside the
chain under `approvals/<digest hex>.json` or via `--approvals DIR`,
verifying against an `approvers[]` key that is not an issuing key
(`sod-violation`), committing to the same action (`approval-payload-mismatch`),
within its window (`authorization-expired`); (c) one `task_grant_commitment`
across the run (reason `grant` on `flow-binding-mismatch`) and, for a
cancelled parent with `--runs-dir DIR`, every child cancelled or completed
within the flow's `cancel_propagation_s` (`cancellation-not-propagated`); (d)
completion evidence after the certificate (else the note
`completion-missing`) and no retry after `unknown` without a `reconciled`
completion (`retry-without-reconciliation`).

**Findings are not verdicts.** The six-value verdict set is unchanged; each
finding is a `FINDING` line beside the verdict of the step it names, the run
report lists every finding, and a run with any finding is reported `RUN
VERDICT: NOT CLEAN — evidence verified …` with exit code **3** (exit 1 is
still an evidence failure, which lists the findings too; exit 2 is
`--require-convergent` unmet). An effect step whose signature verifies and
whose authorization is missing is a verified certificate of an unauthorized
action, and the report says both. Each check reports UNCHECKED when its
input is absent: the flow registry (B16 freshness, B14's window), the
approvals directory, the runs directory, a field's disclosure.

Verifier inputs: `--dir`, `--trust-bundle` (needed to resolve
`policy_authorities[]` and `approvers[]`; a single `--pubkey` resolves
`keys[]` only; by default the verifier looks for `trust-bundle.json`, then
`issuer-pubkey.pem`, in `--dir` and its ancestors, then `examples/`),
`--flow-registry DIR` (repeatable), `--disclosure DIR`, `--methods DIR`,
`--approvals DIR` (default `<dir>/approvals`), `--runs-dir DIR` (child runs
as `<DIR>/<run_id>/run.dec.json`, or any `run.dec.json` below it),
`--require-convergent`.

**Span attributes of the effect-step evidence** (paper §4.3, spec/01
*Telemetry attributes*; the shared attribute table of the companion
publications): `dec.authz_cert_digest` is the sign-then-digest sha256 of
the authorization evidence, set on the hosting span before the step
executes; `dec.completion_cert_digest` the same digest of the completion
evidence, set after completion; `dec.approval_digest` the digest of the
`human_approval` the decision cites (`decision.approval_ref`). They join
`dec.step_cert_digest` and `dec.run_cert_digest`. This repository documents
and verifies the artifacts those digests name; it emits no telemetry — a
coverage engine counts, for each effect step, whether the span carries a
`dec.authz_cert_digest` that verifies.

## Issuing authority (reference)

`tools/dec_authority.py` is the operator-side reference authority
(spec: `spec/02-issuing-authority.md`): key lifecycle behind a provider
interface (init / rotate / revoke; file-backed keys are development grade —
production custody belongs in a KMS/HSM), a Git-distributable **trust bundle**
(`dec-trust/0.2`, with optional `flow_registries[]`, `policy_authorities[]`
and `approvers[]`; `dec-trust/0.1` still accepted), and the **issuance-time
policy gate**: an ND0 claim is refused unless the method digest is
registered to a deterministic-runtime profile, and — as of v0.2 — a request
bound to a declared flow step is refused when the flow or step does not
exist (`flow-not-found`), when a declared `method.digest` differs
(`method-digest`, binding B5), or when the class is more deterministic than
declared (`class-upgrade`); a less deterministic class is accepted with a
`class_downgrade` note in the issuance log. The 2026-10-11 revision adds
gates 2f–2k: an effect-step certificate needs a preceding matching `allow`
(`effect-without-authorization`); a decision record citing an approval is
chained only when the approval verifies against a registered approver key
that is not an issuing key and commits to the same inputs (`sod-violation`,
`approval-payload-mismatch`); one task grant per run (`grant`); attempt n+1
only after attempt n's completion is `failed | reconciled`
(`retry-without-reconciliation`) and within `attempts.max`
(`attempts-exceeded`); ND1 hosted only for an entered configuration record,
ND0 hosted never (`hosted-method`); closure writes `outcome` (declared, else
`outcome-undeclared`), `termination`, `terminated_at`, `via`, `children[]`
and `completion: none` entries. Certificates that shouldn't exist are never
born; the authority withholds a certificate, never the step. The verifier
accepts `--trust-bundle` and enforces key status and validity windows
(revoked ⇒ always fail; retired ⇒ valid only inside its window).

Three classes of key sign the evidence, and they are disjoint by key id:
the authority's `keys[]` (step certificates, completion evidence, run
certificates), `policy_authorities[]` (authorization evidence — in the
reference a second key held by the same process, `init-policy-authority`;
in a separated deployment a `KeyProvider` that forwards the assembled record
for signature) and `approvers[]` (human approvals, signed with the
approver's own key; the store holds only the public half,
`register-approver`). Publishing a policy authority's key says who signed a
decision record, not how the decision was reached — nothing in this
repository describes making one.

```bash
python3 tools/dec_authority.py init --dir .dec-authority --issuer-id you.example
python3 tools/dec_authority.py init-policy-authority --dir .dec-authority --issuer-id policy.you.example
python3 tools/dec_authority.py register-approver --dir .dec-authority --id approver:a.you.example --key-id a-2026-10 --public-key-pem approver.pem
python3 tools/dec_authority.py register-flows --dir .dec-authority --id flows.you.example --ref flows/
python3 tools/authority_demo.py   # issue → rotate → revoke, plus every v0.2 refusal incl. gates 2f–2k; CI-enforced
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

## Runtime adapter (0.3.0-dev, session S4)

The claim of paper §3 — *the certificate layer is a wrapper at step
boundaries, not a new runtime; your agent's deterministic islands are
already there, start signing them* — is executable as of 0.3.0-dev.
`agent_dec.runtime` (`tools/runtime.py`) is a runtime-neutral library any
runtime calls at its step boundaries: `Recorder.step` executes a callable
and certifies it (commitments, disclosure files, the member file, every
member through the authority's gate); `Recorder.authorize` obtains the
policy-decision record from a caller-supplied **policy callable** and
chains it; `Recorder.effect` is the effect-step triple per attempt
(authorization → the step → completion, with `unknown` completions,
reconciliation and retries under one idempotency key); `Recorder.close`
issues the run certificate. The directory it leaves verifies with
`dec-verify --dir <out>` unchanged. The adapter records; it does not
decide: nothing in it describes how a policy decision is made, and it
adds exactly one rule beyond the gate — a denied effect step's callable
is not executed (the gate would withhold the certificate; the adapter
withholds the execution, because a certificate rule cannot reach a side
effect that already happened). A refusal by the gate is surfaced to the
caller, never swallowed or downgraded. Keys stay file-grade in this
release: `KeyProvider` is the seam a KMS-backed authority implements.

Two things sit on top of it. `agent_dec.flow_runner.FlowRunner`
(`tools/flow_runner.py`) executes a `flow.spec/v0.2` descriptor over
Python callables — `next`, `choice`/`loop` branches, `on_fail {to |
outcome, latch}`, loop bounds in all four `on_exceed` forms, effect steps
with `attempts`, declared outcomes — and closes the run with `outcome`,
`termination` and the realized `via` map; it is the smallest thing that
is a real runtime and the reference a hosted runtime is measured
against, not an agent framework. `agent_dec.adapters.langgraph`
(`tools/adapters/langgraph_binding.py`; optional extra
`agent-dec[langgraph]`, pinned) wraps LangGraph nodes as steps: the state
a node receives is its certified inputs, the delta it returns its
certified outputs, an effect node goes through the policy callable, and a
non-JSON state value is a documented error.

```bash
python3 examples/runtime/run_quote_issue.py              # quote-issue@2.1.0 through the FlowRunner, ephemeral keys
python3 tools/verify_dec.py --dir examples/runtime/quote-issue --flow-registry examples/flow-bound/flows \
    --methods examples/methods --require-convergent      # verified-replayed s4, claims checked, s6 triple; convergent
python3 examples/runtime/run_quote_issue.py --degraded   # s5 fails -> s6 via the latched on_fail edge; convergent by declaration
pip install langgraph==0.2.60 && python3 examples/runtime/run_langgraph.py   # a three-node certified graph
tools/run_examples.sh                                    # all of the above, regenerated and verified
```

The generated runs under `examples/runtime/*/` are regenerated with
ephemeral keys and are not committed: the committed artifacts are the
scripts, so the signed example set of paper §7 stays exactly the one
`tools/make_example.py` produces. The API, the file layout and what the
adapter guarantees are in [`docs/runtime-adapter.md`](docs/runtime-adapter.md);
the decisions in [`docs/adr/`](docs/adr/) (ADR-0001 runtime-neutral core,
0002 the flow runner, 0003 the LangGraph binding, 0004 keys stay
file-grade, 0005 hosted methods, ND2 steps and the one runtime rule).

## Repository layout

```
paper/               preprint v0.2 (CC0 1.0, defensive publication) + figures
spec/                certificate format + issuing authority specs (v0.2), JSON Schema (2020-12)
docs/                architecture (prose + message tables) + governed topology and interaction documents
docs/diagrams/       *.topology.yaml, *.interaction.yaml, vendored schemas/ + SOURCE
examples/            cargo-load-margin run (canonical signed example), trust bundle, issuer pubkey, methods (+ configuration records), disclosure files
examples/hosted/     one hosted ND1 step (configuration_record evidence)
examples/flow-bound/ quote-issue@2.1.0 run (flow-bound; s5 claims, s6 effect triple), flows/ (the canonical descriptor),
                     variants/ (s5-degraded, s6-reconciled, s6-approval), cancelled/ (parent, child), negative/ (one directory per finding)
examples/runtime/    run_quote_issue.py, run_langgraph.py — the runtime-adapter examples (output regenerated, never committed)
tools/               generator, verifier, authority, authority demo, topology check, runtime adapter (runtime.py, flow_runner.py,
                     adapters/langgraph_binding.py), run_examples.sh; vendor/ (polydiagram validator)
docs/adr/            architecture decision records of the runtime adapter (ADR-0001 … 0005)
tests/               pytest suite (schema, JCS, steps 1b/1c/1d, conformance, authority gates, the example set, byte-flip, packaging,
                     the runtime adapter, FlowRunner, the LangGraph binding, the runtime examples)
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

v0.2 (revision of 2026-10-11): format and schema with the optional flow and
trace bindings, the claims manifest, the authorization / completion evidence
artifacts and the `human_approval` attestation, task grants and children,
declared degradation in the manifest, hosted methods; the signed example set
of paper §7 (two runs, three variants, a cancelled pair, a hosted run, seven
negatives); offline verifier (structural across kinds, flow binding,
reference integrity, effect evidence, chain, signatures, disclosure with
per-field salts, ND0 bit-replay in a bundled mini det-runtime, the extended
conformance reading); issuing authority with gates 2b–2k and `dec-trust/0.2`
with its three key classes. As of 0.3.0-dev (unreleased) the
runtime adapter above: the runtime-neutral `Recorder`, the `FlowRunner`,
and one agent-framework binding (LangGraph). Specified but not shipped
(contributions invited): transparency-log anchoring, TEE issuance
profile, W3C VC envelope, further agent-framework bindings and a hosted
(KMS-keyed) runtime, the flow-registry countersignature (the bundle
carries the key slot), pre-execution plan verification, a disclosure
convention for completion commitments. Limits are stated plainly in paper
§8 — a DEC certifies *execution*, never method correctness; generative
steps are attested, never certified; the flow binding is the operator's
assertion, checked for consistency, not proven; conformance is not
authorization; claims-completeness is asserted; compensation is not
declarable; the external effect is unproven; grant scope is not verified
here; erasure is an operation on the disclosure store (delete a payload and
its salt and the chain still verifies, the field unchecked).

## License

Code and schemas: Apache-2.0 (see `LICENSE`). Paper (`paper/`) and
specification prose (`spec/*.md`): **CC0 1.0** — the paper is deposited on
Zenodo as a defensive publication (prior art).

## Citing

See `CITATION.cff`. A Zenodo DOI is minted per tagged release; the concept DOI
above always resolves to the latest version.
