# agent-dec Architecture

Component and interaction documentation for the DEC reference implementation.
Normative definitions live in [`../spec/01-certificate-format.md`](../spec/01-certificate-format.md)
and [`../spec/02-issuing-authority.md`](../spec/02-issuing-authority.md); this
document is explanatory. The component topology is expressed as a
**governed diagram document** — [`diagrams/dec-components.topology.yaml`](diagrams/dec-components.topology.yaml),
conforming to the companion Polydiagram `diagram.spec` specification and
validated in CI. As of v0.2 the issuance and verification **interactions are
governed documents too**: [`diagrams/dec-issuance.interaction.yaml`](diagrams/dec-issuance.interaction.yaml)
and [`diagrams/dec-verification.interaction.yaml`](diagrams/dec-verification.interaction.yaml)
are `diagram.spec/v0.2` `Interaction` documents whose participants are bound
to the topology's node ids and whose messages are typed events, validated in
CI by the companion validator's DG11 rule (every participant resolves to a
base topology node; every message endpoint resolves to a participant; `seq`
strictly increasing). They **replace** the v0.1 Mermaid sequence diagrams,
which were the companion spec's own example of an ungoverned interaction
view; keeping both would invite drift. The sections below describe each
interaction in prose and as a message table so a reader of this file needs
no YAML; the YAML is the artifact CI checks.

Terminology follows the three companion publications (paper §1.4): a
**step** is one component performing one operation, the unit of a run and of
a declared **flow**; a **run** is one execution instance (`run_id`, by default
the trace id of the trigger span); a **certificate** is the replayable
artifact for an ND0/ND1 step and an **attestation** the artifact for an
ND2/ND3 step; the **run certificate** is the signed chain head whose manifest
is the realized step DAG.

## Components

| Component | Topology node | Role | Reference code |
|---|---|---|---|
| Agent runtime | `runtime` | Executes the hybrid step DAG; calls the authority at step boundaries, passing the flow identity and trace id when the run executes a declared flow | adapter contract, spec/01 §Adapters; as of 0.3.0-dev the runtime adapter `tools/runtime.py` (`Recorder`), the declared-flow runner `tools/flow_runner.py` (`FlowRunner`) and the LangGraph binding `tools/adapters/langgraph_binding.py` — see [`runtime-adapter.md`](runtime-adapter.md) and [`adr/`](adr/) |
| Issuing authority | `authority` | Policy gate + signing; computes chain fields; owns run chain state; enforces the flow binding (spec/02 gate 2b–2e) | `tools/dec_authority.py` (`Authority`) |
| Key provider | `keys` | Custody abstraction: dev = files, production = KMS/HSM | `KeyProvider` / `FileKeyProvider` |
| Method registry | `registry` | Digest → runtime-profile map; registering = the review event | JSON, Git-authoritative |
| Flow registry (v0.2) | `flows` | Declared flows (`flow.spec/v0.2` documents) resolved by id@version at issuance (binding B5, class rule) and at verification (step 1b, conformance reading); declaring = the review event | directory of `*.flow.yaml`, Git-authoritative; `--flow-registry` |
| Certificate store | `store` | Append-only home for issued certs (filesystem in the reference) | demo writes per-run dirs |
| Trust bundle | `bundle` | Published keys with status + validity windows, plus optional `flow_registries[]` (`dec-trust/0.2`) | `AuthorityStore.trust_bundle()` |
| Verifier | `verifier` | Offline: structural, flow binding (1b), reference integrity (1c), effect evidence (1d), signatures, disclosure, ND0 replay; optional conformance reading, printed apart from the evidence verdict | `tools/verify_dec.py` |
| Policy authority (revision 2026-10-11) | `policy` | Signs the policy-decision record the authority chains before an effect step's certificate (`kind: authorization`); its key is published as `policy_authorities[]`. In the reference a second key held by the same process; in a separated deployment the authority forwards the assembled record for signature | `AuthorityStore.init_policy_authority()`, `Authority.authorize_step()` |
| Approvers (revision 2026-10-11) | `approvers` | People who sign `human_approval` attestations with their own keys, published as `approvers[]`; an approval is an input a decision may cite by digest (`decision.approval_ref`; `dec.approval_digest` on the hosting span), never an authorization | `AuthorityStore.register_approver()`, `sign_approval()` |
| Transparency log | — | Future hardening rung; integration point is `run.transparency_log` | out of scope v0.1/v0.2 |

The `flows` node is new in the v0.2 topology; the authority reads it on the
`policy lookup` path beside the method registry, and the verifier reads it on
a `flow resolution` path beside the trust bundle. The `policy` and
`approvers` nodes (revision 2026-10-11) sign beside the authority's own key
and publish to the bundle; nothing in the topology, the interactions or the
code describes how a policy decision is made.

The revision of 2026-10-11 (paper §4.5–§4.6, spec 01 and 02) changes the
component picture in two places, both carried into the topology and the
interaction documents below (implementer pass of 2026-10-14). First, two further
signers appear beside the authority's own key: a **policy authority** (node
`policy`, group `operator`), whose signed policy-decision records the
authority chains *before* an effect step's certificate, and **approvers**
(node `approvers`, group `people`), whose `human_approval` attestations a
decision record may cite by digest; the trust bundle publishes both as the
`policy_authorities[]` and `approvers[]` classes, and the verifier resolves
them beside `keys[]`. Second, the issuance interaction gains messages around
an effect step — `authorize-step` (runtime → authority → policy → authority,
chained), the step certificate as before, and `complete-step` (runtime →
authority, chained) — and the verifier gains `reference-integrity` (step 1c)
and `effect-evidence` (step 1d) messages between `structural` and
`resolve-key`, plus a `load-children` message to the `store` when
`--runs-dir` is given; the authority neither makes the policy decision nor
refuses the step (it withholds the certificate), and the verifier reports
findings beside verdicts, never in place of them.

## Issuance (per step) and run closure — `dec-issuance.interaction.yaml`

Participants (bound to topology node ids): `runtime`, `authority`,
`registry`, `flows`, `keys`, `policy`, `store`. No `flow` binding on the
document itself: this is the reference implementation's own interaction, not
a business flow. The `Interaction` kind has no branching construct, so each
refusal is a separate message whose `event` names the condition; the prose
carries the "otherwise". Messages 1–3 and 14–17 apply to an effect step only
(revision 2026-10-11); for any other step the sequence runs 4–13, then
18–22.

| seq | from | to | event | kind | note |
|---|---|---|---|---|---|
| 1 | runtime | authority | `authorize-step` — effect step, before the step boundary (revision 2026-10-11): subject (run_id, step_id, flow?, trace_id?, task_grant, idempotency_key, attempt), decision fields (decision_id, allow \| deny, reason?, policy_version, as_of, limits?, expiry?), intended inputs commitment, approval? | sync | gates 2f–2h; a cited approval is validated (B11, B15, window) before chaining: `sod-violation` \| `approval-payload-mismatch` \| `authorization-expired` refuse |
| 2 | authority | policy | `sign-decision-record` — the assembled, unsigned policy-decision record; chain fields computed by the authority | sync | the authority neither makes the decision nor records how it was made |
| 3 | policy | authority | `decision-record` — signed (Ed25519, policy authority key); chained as `kind: authorization` | sync | its digest is `dec.authz_cert_digest` on the hosting span; a `deny` is chained as evidence and never authorizes |
| 4 | runtime | authority | `step-boundary` — subject (run_id, step_id, class, flow?, trace_id?, task_grant?, idempotency_key?, attempt?), method {ref, version, digest, kind?}, commitments, environment, evidence, claims?, children? | sync | the adapter call of spec/01 |
| 5 | authority | authority | `assemble` — chain.position/prev from own run state; `subject.step_id` set from `flow.step` when bound | sync | chain fields never accepted from the caller |
| 6 | authority | registry | `method-lookup` — digest → profile | sync | ND0 requires a `det-runtime-*` profile; ND1 hosted requires profile `hosted` (2j) |
| 7 | authority | flows | `flow-lookup` — flow.id@version → declared step (effect, attempts.max, outcomes) | sync | only when the request carries `subject.flow` |
| 8 | authority | runtime | `policy-refused` — reason: `nd0-unregistered` \| `model-missing` \| `flow-not-found` \| `method-digest` \| `class-upgrade` \| `effect-without-authorization` \| `retry-without-reconciliation` \| `attempts-exceeded` \| `hosted-method` \| `grant` | sync | caller may degrade the claim (re-issue as ND2-attested, or unbound) |
| 9 | authority | authority | `schema-validate` (+ `class_downgrade` note to the issuance log when issued class is less deterministic than declared; `claims[]` copied verbatim, 2k) | sync | |
| 10 | authority | keys | `sign` — JCS(cert minus signature) | sync | |
| 11 | keys | authority | `signature` — Ed25519 | sync | |
| 12 | authority | runtime | `step-certificate` — signed | sync | |
| 13 | authority | authority | `advance-chain` — prev = sha256(JCS(signed cert)) | sync | the digest the hosting span records as `dec.step_cert_digest` |
| 14 | runtime | authority | `complete-step` — effect step, after it (2i): status `completed` \| `failed` \| `unknown` \| `reconciled`, outputs commitment, external_ref? | sync | refused `completion-unmatched` when no certificate for the key and attempt precedes it |
| 15 | authority | keys | `sign` — completion evidence (`kind: completion`), same sign-then-digest rule | sync | |
| 16 | keys | authority | `signature` — Ed25519 | sync | |
| 17 | authority | runtime | `completion-evidence` — signed, chained | sync | its digest is `dec.completion_cert_digest` on the hosting span |
| 18 | runtime | authority | `close-run` — run_id, agent_version, outcome?, termination?, terminated_at?, via?, completion_none? | sync | |
| 19 | authority | authority | `build-manifest` — [step_id, class, cert_digest, flow_step?, via?, completion?]\*; head = digest of the final chain member of any kind; outcome checked against the declared outcomes (`outcome-undeclared`); children[] aggregated from the spawning certificates; `completion-missing` refused; subject.flow/trace_id copied from the bound step certificates (refuse if they disagree) | sync | |
| 20 | authority | keys | `sign` — run certificate, same sign-then-digest rule | sync | |
| 21 | authority | runtime | `run-certificate` — signed | sync | its digest is `dec.run_cert_digest` on the trigger span |
| 22 | runtime | store | `append` — step certs + evidence artifacts + run cert (+ approvals beside the chain) | async | |

The two load-bearing details are unchanged from v0.1: **chain fields are
computed by the authority**, never accepted from the caller, so ordering
cannot be fabricated; and the **refusal carries a reason**, so a runtime can
degrade the claim (re-issue the step as ND2-attested, or re-issue it unbound
when the flow cannot be resolved) instead of failing the step — the
graceful-degradation hook adapters build against. A third detail is new in
v0.2: **the flow identity is copied, checked, and signed, never inferred** —
the authority binds a certificate to the declared step the runtime names,
refuses the binding when the declaration disagrees (method digest, class),
and otherwise carries it under the signature; it does not, and cannot,
confirm from inside the operator boundary that the step *was* that business
step (paper §8).

## Verification (offline) — `dec-verification.interaction.yaml`

Participants: `verifier`, `bundle`, `flows`, `store`, and `methods` — a
participant for the method artifacts, bound to the `registry` node (the
artifacts the registry's digests name). Approvals and child runs are loaded
from the store beside the chain (messages 7–8); the policy authority and the
approvers never take part in verification — only their published keys do,
through the bundle.

| seq | from | to | event | kind | note |
|---|---|---|---|---|---|
| 1 | verifier | store | `load` — every `*.dec.json` chain member (step certificates; `kind: authorization` \| `completion`) + run.dec.json (`dec_version` 0.2; 0.1 accepted with a warning) | sync | |
| 2 | verifier | verifier | `structural` — schema; chain arithmetic across kinds (head = last member of any kind); manifest/head binding; manifest `children[]` aggregation | sync | step 1 |
| 3 | verifier | verifier | `flow-binding-internal` — FB1–FB3: step_id == flow.step; run cert flow/trace_id agree with every step; manifest flow_step mirrors; run_id vs trace_id (`explicit-run-id` note) | sync | step 1b, first half; only when `subject.flow` present |
| 4 | verifier | flows | `flow-resolve` — flow.id@version → declared steps (effect, attempts, outcomes, cancel_propagation_s, max_decision_age_s) | sync | step 1b, second half; only with `--flow-registry` or a bundle `flow_registries[]` entry; otherwise FB4 reported *unchecked* |
| 5 | verifier | verifier | `flow-binding-declared` — FB4: step exists; ND0/ND1 method digest equals declared; class not more deterministic than declared (`class-downgrade` note otherwise) → `flow-binding-mismatch` on failure | sync | |
| 6 | verifier | verifier | `reference-integrity` — `claims[]`: ref resolves to an earlier step certificate (`claim-unreferenced`, `claim-order`); commitment equals the referenced output or the disclosed field (`claim-commitment-mismatch`; *unchecked* without disclosure) | sync | step 1c |
| 7 | verifier | store | `load-approvals` — `approvals/<digest>.json` cited by `decision.approval_ref` (or `--approvals`) | sync | step 1d(b); *unchecked* when absent |
| 8 | verifier | store | `load-children` — child run certificates named by `manifest.children[]`, from `--runs-dir` | sync | step 1d(c); *unchecked* when absent |
| 9 | verifier | verifier | `effect-evidence` — (a) authorization: `effect-without-authorization` \| `authorization-expired` \| `authorization-stale`; (b) approval: `sod-violation` \| `approval-payload-mismatch` \| `authorization-expired`; (c) grants (reason `grant`) and children: `cancellation-not-propagated`; (d) completion (note `completion-missing`) and attempts: `retry-without-reconciliation` | sync | step 1d; findings beside verdicts, never in place of them |
| 10 | verifier | bundle | `resolve-key` — (issuer.id, key_id) in the class the member's kind needs: `keys[]` (step certificates, completions, run), `policy_authorities[]` (authorization), `approvers[]` (human_approval) | sync | |
| 11 | verifier | verifier | `key-fail` — unknown / wrong class / revoked / issued_at outside window → FAIL (named reason); an approval with no `approvers[]` key is `sod-violation` | sync | |
| 12 | verifier | verifier | `verify-signature` — Ed25519 over JCS(member minus signature) | sync | step 2 |
| 13 | verifier | verifier | `disclosure` — recompute salted commitments per field (when payload + salt provided); per-field salts for path-level claims | sync | step 3 |
| 14 | verifier | methods | `fetch-method` — by digest (ND0 with disclosed inputs); a hosted method's configuration record is digest-validated, never executed | sync | step 4 |
| 15 | verifier | verifier | `replay` — bit-replay in mini det-runtime; compare outputs | sync | |
| 16 | verifier | verifier | `evidence-verdict` — per-step {verified-replayed \| verified-attested \| disclosed-mismatch \| chain-broken \| signature-invalid \| flow-binding-mismatch}; run verdict = weakest step; findings listed beside it (`NOT CLEAN`, exit 3) | sync | step 5 |
| 17 | verifier | verifier | `conformance-reading` — convergent \| absent(…) \| divergent(off-plan \| repeat \| order \| degradation \| latched re-entry \| outcome \| gate-authority \| attempts-exceeded \| cancellation-not-propagated …), from the manifest's `flow_step`/`via` order, `outcome` and `termination` against the declared DAG; printed **after** and apart from the evidence verdict; never changes it | sync | only with a resolved flow (spec/01 *Conformance reading*) |

Message 17 is the one most easily over-read, so the interaction document
names it separately and the verifier prints it under its own heading: a
divergent run with intact evidence is a verified run that went off-plan; a
convergent run with a broken signature is unverified. Conformance is a
statement about the *shape* of what ran, after the fact; it is not an
authorization and says nothing about whether the plan was wise (paper §6.4).
Messages 6–9 (revision 2026-10-11) produce *findings*, not verdicts: the
six-value verdict set is unchanged, every finding is printed beside the
verdict of the step it names, and a run with any finding is reported `NOT
CLEAN` (exit 3) with its evidence verdict intact — a verified certificate of
an unauthorized action is reported as both.

## Key lifecycle

The key-lifecycle state machine and the chain-structure sketch below are not
interaction views — the `Interaction` kind models participants exchanging
typed events over time, not states or data structure — so they remain inline
Mermaid until the companion specification has a kind for them. They carry no
node ids and nothing in CI depends on them.

```mermaid
stateDiagram-v2
    [*] --> active: init / rotate (new key_id)
    active --> retired: rotate (not_after stamped)
    active --> revoked: revoke
    retired --> revoked: revoke
    note right of retired
        verifies certs whose issued_at
        falls inside [not_before, not_after]
    end note
    note right of revoked
        fails ALL certs, regardless of
        timestamps (compromise semantics)
    end note
```

## Chain structure

```mermaid
flowchart LR
    G((genesis)) --> S1
    subgraph RUN["run (hybrid step DAG, chain order)"]
      S1["s1 · ND0<br/>certified — replayable"]
      S2["s2 · ND2<br/>attested — conformance"]
      S3["s3 · ND0<br/>certified — replayable"]
    end
    S1 -- "chain.prev = sha256(JCS(signed s1))" --> S2
    S2 -- "chain.prev = sha256(JCS(signed s2))" --> S3
    S3 -- head --> RC["run certificate<br/>manifest: digests of s1..s3 (+ flow_step when bound)<br/>signed"]
```

Sign-then-digest rule everywhere: the signature covers the canonical form
*without* `signature`; the chain digest covers the canonical form *with* it —
so the chain protects the signatures too, and the same digest is what a
hosting span records as `dec.step_cert_digest`, so span and chain agree. The
sketch shows the cargo-load-margin run (the canonical signed example, no flow
binding); the flow-bound `quote-issue` run under `examples/flow-bound/` has
the same structure over six steps with `flow_step` on every manifest entry.
The paper's Figures 1–2 render the chain/boundary structure and the
issuance/verification dataflow for the PDF form of the record.
