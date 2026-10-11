# Deterministic Execution Certificates: Verifiable Evidence for Hybrid LLM-Agent Workflows

**Jeff Gray** — Independent — [ORCID 0009-0005-6796-6576](https://orcid.org/0009-0005-6796-6576) — [azimuth.ink](https://azimuth.ink)

*Preprint, v0.2 — 2026-10-10. Deposited on Zenodo as a defensive publication (CC0 1.0 public-domain dedication): DOI [10.5281/zenodo.21525232](https://doi.org/10.5281/zenodo.21525232) (v0.1 deposit; the v0.2 version DOI is added under the same record when minted). Companion open specification and reference verifier: agent-dec (see Data & Code Availability).*

---

## Abstract

When an LLM agent acts in a regulated domain, "the model followed its instructions" is not an audit answer. Auditors, regulators, and downstream systems need a different statement: *this specific output was produced from these specific inputs by this specific, reviewed, versioned method* — and they need to be able to check it without trusting the operator's word. Yet agent executions are hybrid: some steps are genuinely deterministic (a limit calculation, a rules evaluation, a unit conversion), while others are irreducibly generative. Treating the whole run as an opaque LLM transaction throws away the verifiability the deterministic majority could provide; treating it as fully deterministic is a lie. This paper proposes the **Deterministic Execution Certificate (DEC)**: a signed, hash-chained, per-step evidence artifact for agent workflows. Each step in an agent run is classified by nondeterminism level (ND0 fully deterministic through ND3 open generation). ND0 steps receive *replayable certificates* — commitments to inputs, outputs, and the exact versioned method, such that a verifier can re-execute and confirm bit-for-bit correspondence. Generative steps receive *bounded-nondeterminism attestations*: provenance of the full generation configuration, the behavioral contract the component was certified against, and stability statistics from repeated conformance probing — an honest certificate of what can be certified, in place of a false certificate of determinism. Step certificates chain by hash into a run-level certificate, so an end-to-end agent transaction is verifiable step-by-step, and the boundary between computed and generated content is cryptographically explicit. We define the certificate format (canonicalized JSON, Ed25519 signatures, salted commitments for selective disclosure), the verification procedure, and the trust model (attestation issuers replacing reputation); we position DECs against supply-chain provenance (in-toto, SLSA), verifiable credentials, trusted execution, and zero-knowledge ML; and we state the limits plainly — a DEC proves the declared method executed, never that the method is right, and generative steps are attested, not certified. An open specification, JSON Schema, worked signed example, and reference verifier accompany the paper. Version 0.2 adds an optional binding from each certificate to a declared flow step and to the OpenTelemetry trace of the run, so that the run certificate's manifest — the realized step DAG — can be read against the declared flow as a conformance statement about which steps ran; that statement is reported beside the evidence verdict, never upgrades it, and says nothing about whether the plan was wise.

**Keywords:** LLM agents, auditability, attestation, provenance, verifiable computation, AI governance, determinism, hash chains, regulated industries, declared flows, conformance, defensive publication, prior art

**Relationship to companion work.** This disclosure is one of three companion publications. *The Polymorphic Diagram* (Gray 2026b, DOI 10.5281/zenodo.21524592) embeds declared flows in a governed architecture-as-code substrate with bidirectional conformance and a live diagram surface, and owns the `flow.spec` descriptor schema. *Flow-Based Telemetry Coverage* (Gray 2026a, DOI 10.5281/zenodo.21415947) owns consequence-based tiering, SLA-to-SLO decomposition, required-telemetry and answerability specification, and the multi-dimensional coverage score. This paper owns the per-step evidence model, the certificate and attestation formats, the verification procedure, the issuing-authority model, and the bindings from certificates to declared flow steps and traces. The three share the terminology and identity bindings reproduced in the Terminology section.

---

## 1. Introduction

### 1.1 Two sentences that sound alike and are not

Consider an operations agent that tells a flight dispatcher the aircraft can accept another 4,312 kg of cargo. There are two ways this number can have come to exist:

1. A language model, constrained by rules in its context, generated it.
2. A reviewed, versioned load-margin procedure — a small executable artifact the carrier's compliance function signed off on — executed on the aircraft's certified limits and current load, and the model merely *presented* the result.

To the dispatcher these look identical. To an auditor they are different universes. The first is defensible only statistically ("our evals show the model is usually right"); the second is defensible *transactionally* ("here is the procedure, its version, its inputs, and a proof this output follows"). Regulated industries have always demanded the second kind of answer for consequential computations, and emerging AI governance regimes are converging on the same demand: record-keeping and traceability obligations for high-risk AI systems (e.g., the EU AI Act's logging provisions; the NIST AI Risk Management Framework's emphasis on traceable, documented operation) presuppose that operators can reconstruct *what happened*, per transaction, with evidence.

The industry's current answer is uncomfortable. Agent platforms increasingly advertise "deterministic logic," but the phrase usually means *LLM-constrained rule-following* — the model is asked nicely to follow rules — which is precisely sentence (1) wearing sentence (2)'s clothes. Meanwhile, teams that do build genuine deterministic engines inside their agents have no standard way to *prove* which path produced a given output. The evidence exists in scattered logs; the claim is unverifiable by anyone outside the operator.

### 1.2 The observation this paper builds on

Real agent executions are **hybrid workflows**: a directed graph of steps in which classification, retrieval ranking, calculation, policy evaluation, and free generation interleave. (We keep *workflow* as the informal noun throughout; when the path is declared in advance as a governed, versioned artifact, it is a **flow** in the sense of the companion papers — see §1.4.) The steps differ fundamentally in their *epistemic character*, and a useful evidence system must respect the difference instead of flattening it. We classify each step by **nondeterminism level** (the *nondeterminism class*, `nd_class` when referring to the field of a flow declaration), ND0–ND3 — the index is the degree of nondeterminism the step admits:

- **ND0 — Deterministic.** Same inputs, same method ⇒ same output, bit-for-bit. Calculations, rules engines, table lookups, deterministic data transforms.
- **ND1 — Bounded selection.** Output drawn from a finite, enumerable set (a classifier's label, a router's choice). Re-execution may vary within the set; the *set* and the selection method are fixed.
- **ND2 — Constrained generation.** Model generation under tight structural constraints (schema-constrained output, low temperature, fixed prompt template). Variation is real but bounded and measurable.
- **ND3 — Open generation.** Free natural-language generation. Variation is the point.

The design thesis: **certify what is certifiable; attest the rest; never blur the boundary.** ND0 (and largely ND1) steps admit genuine *certificates* — machine-checkable proofs of input→output correspondence under a named method. ND2/ND3 steps admit *attestations* — signed, evidenced claims about provenance, contract conformance, and measured stability. A run-level artifact chains both kinds, making the certified/attested boundary itself part of the verifiable record. An auditor examining the 4,312 kg can see, cryptographically, that it emerged from an ND0 step with a replayable certificate — and equally, that the explanatory prose around it emerged from a generative step claiming nothing more than attested provenance.

### 1.3 Contributions

1. A **step-level evidence model** for hybrid agent workflows, keyed to nondeterminism level (§3).
2. The **DEC format**: canonicalized, signed, hash-chained per-step certificates with salted input/output commitments for selective disclosure, composing into run certificates (§4).
3. A **verification procedure** with three replay classes — bit-replayable, tolerance-replayable, attested-only — and an offline reference verifier (§5).
4. A **trust model** in which attestation types with named issuers (publisher identity, method correctness, regulatory compliance, data handling) replace reputation as the basis for composing third-party agent skills, extending compositional verification down to individual derived data elements (§6).
5. An **open specification** with JSON Schema, a worked signed example, and a reference verifier (§7), plus a candid limitations analysis (§8).
6. **Bindings to declared flows and traces** (§4.4, new in v0.2): an optional `subject.flow` block ties a step certificate to a `flow.spec` step; `run_id` defaults to the OpenTelemetry trace id; the hosting span carries the certificate digest; the run certificate's manifest is the realized step DAG against which the declared flow is checked for conformance. Conformance is reported beside the evidence verdict, never as part of it: the binding changes what a certificate can be *compared to*, not what it proves.

### 1.4 Terminology

The three companion publications share one vocabulary. The rows below reproduce, verbatim, the entries of the shared terminology table that this paper uses; the complete table — including the terms this paper does not use (segment, criticality, SLO, SLA, required telemetry, debug scenario, answerability, coverage) — appears in the companion papers. Where this paper previously used a different word, the older word is kept at first use as an alias.

| Canonical term | Definition | Replaces / reconciles |
|---|---|---|
| **flow** | A declared, versioned, owner-attributed, business-meaningful path through the typed component graph, carrying criticality and SLOs. | Same in all three. |
| **step** | The unit of a flow: one component performing one operation. A node. Identified by `step.id` within a flow. Steps may form a DAG via `next`. | PD "step" (keep). FTC "segment" (see below). DEC "step" (keep). |
| **run** | One execution instance of a flow. `run_id` is the OpenTelemetry trace id of the flow's trigger span unless an explicit `run_id` is declared and bound to it. | DEC `subject.run_id` (keep, add binding). PD had no execution-instance term. |
| **trigger** | The event that starts a run and at which the entry component resolves `flow.id`. | PD (keep). FTC: add. |
| **nondeterminism class** (`nd_class`) | `ND0 \| ND1 \| ND2 \| ND3` per DEC §1.2. Optional per step in flow.spec v0.2; required in every DEC step certificate. | DEC (keep). PD/FTC: add. |
| **method** | A content-addressed reference `{ref, version, digest}` to the reviewed, versioned executable artifact a step runs. Required for any step claiming ND0 or ND1; optional otherwise. | DEC (keep). PD step `op` is the human-readable verb label and stays; `method` is added beside it. FTC `operation` (e.g. `POST /api/v1/resource`) becomes `op`. |
| **certificate** | A DEC step certificate for an ND0/ND1 step: replayable. | DEC (keep). |
| **attestation** | A DEC artifact for an ND2/ND3 step, or any typed signed claim by an issuer (DEC §6.1). Never implies determinism. | DEC (keep). |
| **run certificate** | The signed head of the hash chain over a run's step certificates and attestations. | DEC (keep). |
| **audit capsule** | PD §7: materialization-time evidence (commit SHAs, plan, scan findings, post-deploy conformance). Distinct from a run certificate, which is execution-time evidence. | PD (keep); DEC and FTC: define by cross-reference, never conflate. |
| **conformance** | The reflexion triad over declared flows vs. observed trace topology: **convergent**, **absent** (declared, unobserved), **divergent** (observed, undeclared). | PD §5 (keep). FTC: add as a disclosed variant. DEC: cross-reference. |
| **authorized plan** | A declared flow read as the set of steps a run is permitted to take. A divergent finding on an agentic flow is an off-plan execution. | New in all three; see §6.4 of this paper. |

Two of these terms carry a boundary note in this paper's register. An *audit capsule* is the companion pattern's record of how infrastructure came to exist (materialization time); a *run certificate* is this paper's record of what executed on it (execution time); neither stands in for the other. An *authorized plan* is read after the fact (§6.4): a declared flow says which steps a run was permitted to take, and a run certificate says which steps it took, with evidence; nothing in either says the plan was wise.

## 2. Related Work

**Software supply-chain provenance.** in-toto [Torres-Arias et al. 2019] secures a *build* pipeline with signed link metadata per step; SLSA grades provenance rigor; Sigstore [Newman et al. 2022] made signing operationally cheap; reproducible builds [Lamb & Zacchiroli 2022] give bit-for-bit rebuildability for artifacts. DECs are the *execution-time* analogue: where in-toto answers "how was this artifact built," a DEC answers "how was this runtime output produced," per transaction, at agent-step granularity. We borrow the layout-and-link structure and the signing infrastructure attitude directly, and regard SLSA-style provenance of the agent's own components as a *prerequisite* layer beneath DECs.

**Verifiable credentials.** The W3C Verifiable Credentials model supplies the issuer/subject/claim/proof grammar and selective-disclosure vocabulary; a DEC is naturally expressible as a VC whose claim is an execution statement. We keep the core format standalone (canonical JSON + detached signature) for verifier simplicity and note the VC envelope as a profile.

**Trusted execution and remote attestation.** TEEs attest *what code ran on what platform*. That is complementary and stronger where available: a DEC issued from inside an enclave upgrades the trust model from honest-but-auditable operator to hardware-rooted (§6.3). DECs deliberately do not require TEEs, because their primary consumers — auditors, internal risk functions, counterparty systems — mostly face the *evidence-organization* problem before the *malicious-operator* problem.

**Verifiable and zero-knowledge ML.** zkML proves properties of model inference cryptographically, at (currently) substantial cost and limited model scale. DECs occupy the pragmatic point: hash-chained replayable evidence is nearly free at runtime and sufficient for audit regimes that accept re-execution as verification; zk techniques slot in later as an evidence *type* for steps where replay is impossible and hardware trust unavailable.

**Deterministic workflow engines and process provenance.** Workflow-engine literature and scientific-workflow provenance (e.g., W3C PROV) have long recorded lineage; agent frameworks increasingly log traces (OpenTelemetry GenAI conventions, various "agent-ops" platforms). Logging is necessary and insufficient: logs are mutable operator statements. The DEC delta is *commitment and signature at execution time*, per step, with a chain — converting logs into evidence.

**Transparency artifacts for models.** Model cards [Mitchell et al. 2019] and datasheets [Gebru et al. 2021] document components at publication time. DEC attestations for ND2/ND3 steps are the transactional complement: not "what this model is" but "which exact configuration of it ran here, under which certified contract." C2PA's content-provenance manifests [C2PA 2026] are the media-layer analogue — signed assertion sets including AI-generation labels — and their documented assertion-omission attacks illustrate exactly why our certified/attested boundary is itself signed rather than left inferable.

**Signed per-step agent evidence: the 2025–2026 wave.** Between late 2025 and mid-2026 this space became crowded — which we report as candid context and read as validation of the problem. Two individual-submission IETF drafts specify chained agent audit records: the Agent Audit Trail draft [Sharif 2026] adopts exactly the chaining discipline used here — RFC 8785 canonicalization, SHA-256, signature over the record without its signature field, chain over the complete signed predecessor — with a single untyped record kind and an identity-oriented trust level; AIVS [Stone 2026] specifies an offline-verifiable session bundle whose signature covers an aggregate chain hash. NexArt's Certified Execution Records [NexArt 2026], a launched product with a public protocol, signs per-execution records (Ed25519, canonicalized JSON, RFC 3161 timestamps) and distinguishes two coarse surfaces — integrity-witnessed AI executions, explicitly without replay, and bit-replayable deterministic renders — but binds multi-step runs with a flat project hash rather than a per-step chain and carries no graded classification. Academic protocols landed in parallel: Proof of Execution [Rhodes & Kang 2026] issues an attestation certificate only when validity invariants hold over a signed, hash-linked event stream with a pinned replay context, treating the LLM planner as the single irreducible non-reproducible input; OpenKedge [He & Yu 2026] chains intent→policy→outcome for authorization lineage; capability-governance work [Zhou 2026] grades output reproducibility as full/statistical/none as a verification property; and constant-size evidence structures [Kao 2025] give the hash-and-sign audit primitive game-based security foundations. A further cluster of receipt protocols signs per-action receipts without any determinism typing.

To our knowledge, however, none of these openly specifies the particular combination this paper adopts: a *graded* nondeterminism classification (ND0–ND3) that assigns *distinct evidence types* per step — replayable certificates with bit-for-bit re-execution for computed steps, and bounded-nondeterminism attestations that deliberately never assert determinism for generated steps — hash-chained sign-then-digest, with the certified/attested boundary itself bound into the signed record. Every mechanism is standard, and the 2026 drafts demonstrate just how standard; the synthesis and the honesty discipline are the contribution.

## 3. Execution Model

An **agent run** is a finite DAG of **steps**. Each step declares:

- `method`: a content-addressed reference to the versioned executable artifact — a calculation DAG, a rules bundle, a prompt-template-plus-model configuration. The digest is of the *reviewed artifact*, so "which version ran" is not a deployment question but a hash. When the step is flow-bound, binding B5 applies (§4.4): the certificate's `method.digest` must equal the `method.digest` of the declared `flow.spec` step, and an ND0/ND1 claim without a registered method digest is refused at issuance (the authority policy of §7) and at flow validation (the companion validator's DG10 rule).
- `class`: ND0–ND3, asserted by the component and validated at certification time (an ND0 claim is only accepted for methods from a restricted deterministic runtime — no clock, no network, no unseeded randomness; the specification defines the runtime constraints). When the step is flow-bound, the declared `nd_class` of the corresponding `flow.spec` step is an input to the issuance policy: a certificate may carry a class *less* deterministic than declared (and the discrepancy is recorded, as a `class_downgrade` note at issuance and as a verifier finding when a flow registry is supplied), never more. A step whose flow declaration carries no `nd_class` is unconstrained by the declaration: any class may be issued, subject only to the level rules above, and the certificate's class is the only class of record. The declaration bounds what a certificate may claim; it is not evidence that the claim is true.
- `inputs` / `outputs`: the step's data boundary, canonicalized (RFC 8785 JSON Canonicalization) before hashing.
- `environment`: image digest and runtime identity; for ND1–ND3, the full generation configuration — model identity and version, temperature, top-p, seed if honored, context-assembly recipe.

When the agent executes a **declared flow** (Gray 2026b), each step may additionally carry the flow identity `{id, version, step}`; the realized DAG recorded in the run certificate is then comparable to the declared one (§4.4, §6.4). Carrying the flow identity makes a certificate *comparable* to a declaration; it does not make the certificate say anything more about the step than it said without it. A run that executes no declared flow carries no flow identity and is certified exactly as in v0.1.

Steps execute inside an ordinary agent framework; the certificate layer is a wrapper at step boundaries, not a new runtime. This matters for adoption: the claim is not "rebuild your agent," it is "your agent's deterministic islands are already there — start signing them."

A useful consequence of step-level classification: the larger the fraction of consequential outputs an architecture routes through ND0/ND1 methods, the larger the fraction of the run that carries full certificates rather than attestations — and the certificate layer makes that fraction *measurable and demonstrable*, with signed evidence, rather than a marketing claim.

## 4. The Certificate

### 4.1 Per-step DEC

```json
{
  "dec_version": "0.2",
  "subject": { "run_id": "r-7f3a…", "step_id": "s4", "class": "ND0",
               "flow": { "id": "quote-issue", "version": "2.0.0", "step": "s4" },
               "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736" },
  "method":  { "ref": "methods/limits-check", "version": "3.1.0",
               "digest": "sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6" },
  "inputs":  { "commitment": "sha256:5b0d…", "scheme": "salted-jcs-sha256" },
  "outputs": { "commitment": "sha256:e77a…", "scheme": "salted-jcs-sha256" },
  "environment": { "image_digest": "sha256:31af…", "runtime": "det-runtime/1.4" },
  "evidence": { "type": "replay_recipe",
                "detail": { "runtime_constraints": "det-runtime-profile-1", "replay": "bit" } },
  "chain":   { "position": 4, "prev": "sha256:aa90…" },
  "issuer":  { "id": "operator.example", "key_id": "k-2026-10" },
  "issued_at": "2026-10-10T21:04:11Z",
  "signature": { "alg": "Ed25519", "value": "…" }
}
```

Field-level rationale:

**Commitments, not payloads.** Inputs and outputs are salted hashes (`salted-jcs-sha256`: canonicalize, prepend per-field salt, hash). The certificate is thus publishable and PII-free; disclosure is a separate act — the operator reveals payload+salt to an authorized verifier, who recomputes the commitment. Selective disclosure per field follows from per-field salting. This borrows the commitment discipline of verifiable-credential practice without importing its full machinery.

**Method by digest.** The method reference resolves in a Git-authoritative registry; the digest binds the certificate to the exact reviewed content. Method *review* (who approved version 3.1.0, against what tests) is a separate attestation (§6) linkable by the same digest — separating "this ran" from "this was fit to run," which are different claims with different issuers.

**Evidence typed by level.** ND0: `replay_recipe` (deterministic-runtime profile + replay class). ND1: `selection_record` (the enumerated candidate set's digest and the selection features' commitment). ND2/ND3: `conformance_report` — reference to the behavioral contract the component holds, its certification suite results, and **stability statistics**: agreement/variance measured over M repeated probe executions of golden scenarios (the specification recommends M = 5 as a floor), reported with tolerances (e.g., intent-agreement ≥ 0.95, latency p95 bound). The attestation says, precisely: *this configuration, whose provenance is signed, was measured to behave within these bounds on these scenarios, at certification time and on the most recent probe cycle* — and says nothing stronger.

**Chain.** Each step certificate carries the digest of the previous certificate in a canonical topological order (fan-out handled by a Merkle node whose leaves are the parallel branches' head certificates). The **run certificate** signs the head, the run manifest (agent version, ordered step set), and wall-clock bounds. Tampering with any step — reordering, dropping the "inconvenient" one, substituting outputs — breaks the chain arithmetic. Optionally, run-certificate digests are appended to an external transparency log, at which point even the operator cannot silently rewrite history.

**Flow and trace binding (optional).** `subject.flow` is present iff the run executes a declared flow; it names the flow id, the flow version at execution time, and the declared step id, and `subject.step_id` must equal `subject.flow.step`. `subject.trace_id` is the W3C Trace Context trace id of the run's trigger span. `subject.run_id` equals `subject.trace_id` unless the operator declares an explicit run id, in which case both are recorded (the trigger span then carries `flow.run_id` as well, §4.3); in the example above an explicit run id was declared, so the two differ, while in the default case — and in the flow-bound example of §4.4 — `run_id` *is* the trace id. The hosting span of the step carries `dec.step_cert_digest`, the same digest the chain uses, so the join is bidirectional: from the certificate to the trace by `trace_id`, and from the span to the certificate by digest. Both fields participate in canonicalization and signing like every other field, so they cannot be altered after issuance without breaking the signature. The binding is a claim about *which* declared step this certificate belongs to, carried under the same signature as every other claim in it — and, like every other claim in it, it is the operator's assertion, checked for consistency (§5) and not thereby proven true (§8).

<img src="figures/fig1-chain.svg" style="display:block;margin:12pt auto 3pt;width:96%"/>
<p style="text-align:center;font-size:9pt;color:#444">Figure 1 — Step certificates hash-chain into a signed run certificate. The certified/attested boundary is itself part of the tamper-evident record: the nondeterminism level is signed, and the chain digest covers each signed certificate, so the chain protects the signatures too.</p>

### 4.2 What a run certificate lets you say

For a completed agent transaction, the holder can demonstrate to a verifier: the exact sequence of steps; for each, the exact versioned method and environment; which outputs are *computed* (ND0/ND1, replay-verifiable) versus *generated* (ND2/ND3, provenance-attested); that the consequential figure traces to an ND0 certificate; and that nothing was inserted, removed, or reordered after the fact. That is the auditor's sentence (2) from §1.1, made checkable.

### 4.3 The telemetry attribute namespace

The join between a certificate and the run's telemetry is specified once, across the three companion publications, as an OpenTelemetry semantic-convention extension. The table is reproduced here verbatim from the shared source so that the certificate side and the flow side name the same attributes; the `dec.*` rows are this paper's contribution to the namespace, and the remaining rows are owned by the companion papers.

| Attribute | Type | Required | Set by | Meaning |
|---|---|---|---|---|
| `flow.id` | string | yes | entry component at trigger | declared flow id |
| `flow.version` | string | yes | entry component | flow semver at execution time |
| `flow.step` | string | yes | hosting component, on its boundary span | current declared step id |
| `flow.criticality` | string | optional | entry component | `P0..P3` (was `flow.priority` in FTC) |
| `flow.step.criticality` | string | optional | hosting component | per-step override |
| `flow.step.nd_class` | string | optional | hosting component | `ND0..ND3` as declared |
| `flow.run_id` | string | optional | entry component | only when an explicit run id differs from the trace id |
| `dec.step_cert_digest` | string | optional | hosting component, after issuance | sha256 digest of the DEC step certificate for this span's step |
| `dec.run_cert_digest` | string | optional | entry component, at run end | digest of the run certificate |
| ~~`flow.segment.id`~~ | string | deprecated | — | FTC v1.0 name for the step identifier. Accept on ingest as an alias of `flow.step` for one major version; never emit. |
| ~~`flow.priority`~~ | string | deprecated | — | FTC v1.0 name for `flow.criticality`. Same treatment. |

Propagation: `flow.id`, `flow.version`, `flow.step` travel as baggage and are recorded on every span; interior spans inherit; only declared step boundaries update `flow.step`. Metrics carry the same keys as exemplar labels; cost/usage ledger records carry them as columns.

Two notes in this paper's register. Where a certificate's `class` differs from the span's `flow.step.nd_class` (a recorded downgrade, §3), the certificate is authoritative for what was *issued* and the attribute for what was *declared*; the difference is a finding, not a contradiction to be resolved by preferring either. And a span attribute is an operator-emitted label: `dec.step_cert_digest` lets a reader find the certificate, and the certificate's own `trace_id` lets a reader find the span, but neither attribute makes the span evidence — only the certificate is signed.

### 4.4 Binding to declared flows and telemetry

A run certificate on its own establishes what executed. When the run executed a declared flow, four identity bindings — shared with the companion publications, with this paper owning the certificate side of each — make the certificate comparable to the declaration and joinable to the trace. They are normative for `dec_version: "0.2"` whenever `subject.flow` is present:

- **B3 — run ↔ trace.** `run_id` = trace id of the trigger span unless `flow.run_id` is set, in which case both are recorded on the trigger span. (Owner: PD + DEC.)
- **B4 — step ↔ DEC step.** A DEC step certificate for a flow-bound run carries `subject.flow = {id, version, step}`; `subject.step_id` equals `flow.step`; the hosting span carries `dec.step_cert_digest`. (Owner: DEC + PD.)
- **B5 — method ↔ step.** `step.method.digest` in flow.spec equals `method.digest` in the DEC certificate. An ND0/ND1 claim without a registered method digest is rejected at issuance (DEC authority policy) and at flow validation (PD DG10). (Owner: DEC + PD.)
- **B6 — run certificate ↔ conformance.** The run certificate's `manifest.steps[]` is the *realized* step DAG; PD §5 conformance compares it to the declared flow. A run whose realized DAG matches is convergent; extra steps are divergent (off-plan). (Owner: DEC + PD.)

On the certificate side these bindings add only optional elements to the v0.1 format — `subject.flow` and `subject.trace_id` on the step certificate; `subject.flow {id, version}`, `subject.trace_id` and a per-entry `flow_step` mirror on the run certificate — and one verification step (§5, step 1b); every v0.1 certificate remains valid under v0.2 rules. Nothing about the evidence model changes: a flow-bound ND0 step still receives a replayable certificate, a flow-bound ND2 step still receives an attestation, and the bindings say which declared step each belongs to, not whether the declaration was right, the inputs true, or the outcome appropriate (§8).

**Worked illustration (unsigned).** The three companion publications share one running example, the `quote-issue` retail quote flow. Its canonical v0.2 descriptor is reproduced below exactly as it appears in the companion papers and the Polydiagram repository; the digest on s4 is the sha256 of the reviewed `methods/limits-check` 3.1.0 artifact, which the companion repository carries byte-for-byte (§7). Only s4 (ND0) and s5 (ND2) declare a nondeterminism class; s1, s2, s3 and s6 are undeclared in the flow, so the issuing policy assigns their class at runtime and the flow places no declaration-side constraint on them (§3).

```yaml
apiVersion: flow.spec/v0.2
kind: Flow
metadata:
  id: quote-issue
  name: "Retail quote issuance"
  version: 2.0.0
  owner: { business: retail-products, technical: team-quotes }
  criticality: P0
  description: >
    Customer-initiated quote request through pricing, limits check, and
    asynchronous document delivery. Shared running example across FTC, PD and DEC.
spec:
  trigger: { type: user_interaction, description: "Customer submits quote request" }
  steps:
    - id: s1
      component: edge.api-gateway
      op: receive
      kind: sync
      next: [s2]
    - id: s2
      component: identity.session
      op: authorize
      kind: sync
      next: [s3]
    - id: s3
      component: payments.quote-engine
      op: price
      kind: sync
      next: [s4]
    - id: s4
      component: risk.limits-check
      op: evaluate
      kind: sync
      nd_class: ND0
      method: { ref: methods/limits-check, version: 3.1.0, digest: "sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6" }
      slo: { latency_p99_ms: 120, error_rate_percent: 0.01 }
      required_telemetry:
        traces:
          - span_name: risk.limits-check/evaluate
            required_attributes: [flow.id, flow.step, risk.limit_id, risk.decision]
        metrics:
          - { name: step_duration_seconds, type: histogram }
      debug_scenarios:
        - scenario: "Limit evaluated against stale reference data"
          required_data: ["reference-data version per evaluation", "decision by version"]
          verification_query: "<query returning decisions grouped by reference-data version for flow.step=s4 over the window>"
      next: [s5]
    - id: s5
      component: docs.render
      op: generate
      kind: async
      nd_class: ND2
      next: [s6]
    - id: s6
      component: notify.customer
      op: deliver
      kind: async
  slos:
    availability: 99.9
    latency_p95_ms: 1800          # trigger → s4 (synchronous frontier)
    async_completion_p99_s: 120   # trigger → s6
  telemetry:
    required_signals: [trace, metric]
    attribute_namespace: flow
    sampling_floor: 0.10
```

Step s4 (`risk.limits-check`, declared ND0 with a method digest) receives a replayable step certificate whose subject is bound to the declared step. Everything below is illustrative and unsigned — digests, timestamps and the signature are elided — and nothing in it is evidence; the signed, regenerated instance lives under `examples/flow-bound/` in the companion repository (§7).

```json
{
  "dec_version": "0.2",
  "subject": { "run_id": "4bf92f3577b34da6a3ce929d0e0e4736", "step_id": "s4", "class": "ND0",
               "flow": { "id": "quote-issue", "version": "2.0.0", "step": "s4" },
               "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736" },
  "method":  { "ref": "methods/limits-check", "version": "3.1.0",
               "digest": "sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6" },
  "inputs":  { "commitment": "sha256:…", "scheme": "salted-jcs-sha256" },
  "outputs": { "commitment": "sha256:…", "scheme": "salted-jcs-sha256" },
  "environment": { "image_digest": "sha256:…", "runtime": "det-runtime/1.4" },
  "evidence": { "type": "replay_recipe",
                "detail": { "runtime_constraints": "det-runtime-profile-1", "replay": "bit" } },
  "chain":   { "position": 4, "prev": "sha256:…" },
  "issuer":  { "id": "operator.example", "key_id": "k-…" },
  "issued_at": "…",
  "signature": { "alg": "Ed25519", "value": "…" }
}
```

Here no explicit run id was declared, so `run_id` is the trace id (B3). Step s5 (`docs.render`, declared ND2) receives an attestation, bound the same way, whose evidence is a conformance report and whose environment carries the generation configuration — and which claims nothing about determinism:

```json
{
  "dec_version": "0.2",
  "subject": { "run_id": "4bf92f3577b34da6a3ce929d0e0e4736", "step_id": "s5", "class": "ND2",
               "flow": { "id": "quote-issue", "version": "2.0.0", "step": "s5" },
               "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736" },
  "method":  { "ref": "prompts/quote-document", "version": "1.0.0", "digest": "sha256:…" },
  "inputs":  { "commitment": "sha256:…", "scheme": "salted-jcs-sha256" },
  "outputs": { "commitment": "sha256:…", "scheme": "salted-jcs-sha256" },
  "environment": { "image_digest": "sha256:…", "runtime": "agent-runtime/2.1",
                   "model": { "id": "example-lm", "version": "2026-06",
                              "params": { "temperature": 0.2, "top_p": 0.9, "max_tokens": 1024 } } },
  "evidence": { "type": "conformance_report",
                "detail": { "contract": "quote-document.v1", "suite_digest": "sha256:…",
                            "probes": { "runs": 5, "agreement": 0.96 }, "freshness": "…" } },
  "chain":   { "position": 5, "prev": "sha256:…" },
  "issuer":  { "id": "operator.example", "key_id": "k-…" },
  "issued_at": "…",
  "signature": { "alg": "Ed25519", "value": "…" }
}
```

The run certificate carries the flow identity and the trace id, and its manifest lists every step that ran, in chain order, with the declared step each certificate was bound to:

```json
{
  "dec_version": "0.2",
  "kind": "run",
  "subject": { "run_id": "4bf92f3577b34da6a3ce929d0e0e4736",
               "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
               "flow": { "id": "quote-issue", "version": "2.0.0" } },
  "manifest": {
    "agent_version": "quote-agent/1.0.0",
    "steps": [
      { "step_id": "s1", "flow_step": "s1", "class": "ND0", "cert_digest": "sha256:…" },
      { "step_id": "s2", "flow_step": "s2", "class": "ND0", "cert_digest": "sha256:…" },
      { "step_id": "s3", "flow_step": "s3", "class": "ND0", "cert_digest": "sha256:…" },
      { "step_id": "s4", "flow_step": "s4", "class": "ND0", "cert_digest": "sha256:…" },
      { "step_id": "s5", "flow_step": "s5", "class": "ND2", "cert_digest": "sha256:…" },
      { "step_id": "s6", "flow_step": "s6", "class": "ND0", "cert_digest": "sha256:…" }
    ]
  },
  "head": "sha256:…",
  "time_bounds": { "start": "…", "end": "…" },
  "issuer":  { "id": "operator.example", "key_id": "k-…" },
  "issued_at": "…",
  "signature": { "alg": "Ed25519", "value": "…" }
}
```

Only two of the six classes in this manifest are declared. Steps s4 and s5 carry the classes the flow declares (ND0, ND2), and for s4 issuance checked the declaration (B5). Steps s1, s2, s3 and s6 are undeclared in the flow: as in v0.1, the issuing policy assigns their class at runtime from what the component asserts and the level rules allow, and the certificate's class is the only class of record. The ND0 shown for them is what this illustration's runtime assigned — request normalization, session-policy evaluation, rate-card pricing and notification-envelope composition issued as reviewed transforms in the restricted runtime — not anything the flow says; another runtime could issue s3 as ND1 or s6 as ND2 without any declaration-side finding, and the customer-facing send of s6 lies outside the committed input→output boundary of its method, about which the certificate claims nothing.

| Manifest entry | Declared `nd_class` | Issued `class` | Source of the class |
|---|---|---|---|
| s1 | — | ND0 | runtime-assigned at issuance |
| s2 | — | ND0 | runtime-assigned at issuance |
| s3 | — | ND0 | runtime-assigned at issuance |
| s4 | ND0 | ND0 | declared; checked at issuance against the declaration (B5, class rule) |
| s5 | ND2 | ND2 | declared; checked at issuance against the declaration (class rule) |
| s6 | — | ND0 | runtime-assigned at issuance |

A manifest entry *with* `flow_step` is a step certificate that carries `subject.flow`; an entry *without* it is a step that ran outside the declaration, which is how the manifest alone exposes an off-plan step (§6.4).

The hosting spans carry the join attributes of §4.3:

| Span (boundary span of the hosting component) | `flow.id` | `flow.version` | `flow.step` | `flow.step.nd_class` | `dec.*` |
|---|---|---|---|---|---|
| `edge.api-gateway` — trigger span, s1 | `quote-issue` | `2.0.0` | `s1` | — | `dec.step_cert_digest` (s1 certificate); `dec.run_cert_digest` at run end |
| `risk.limits-check/evaluate` — s4 | `quote-issue` | `2.0.0` | `s4` | `ND0` | `dec.step_cert_digest` = digest of the s4 certificate above |
| `docs.render/generate` — s5 | `quote-issue` | `2.0.0` | `s5` | `ND2` | `dec.step_cert_digest` = digest of the s5 attestation above |

Reading the manifest against the declared DAG (B6; the rule is specified in the certificate-format specification and applied in §6.4) gives one of three results per run. Four realized sequences for `quote-issue@2.0.0`, written as the manifest's `flow_step` values in chain order with an unbound step in brackets:

| Realized manifest | Reading |
|---|---|
| `s1 s2 s3 s4 s5 s6` | **convergent** — every step declared, order a topological order of the declared DAG |
| `s1 s2 s3 s5 s6` | **absent: s4** — the limits check did not run; the P0 flow's consequential ND0 step has no certificate |
| `s1 s2 s3 s4 [tools.web-search] s5 s6` | **divergent** — an off-plan step between s4 and s5, with no declared counterpart |
| `s1 s2 s3 s4 s3 s4 s5 s6` | **divergent** — s3→s4 repeated; the declared flow has no `loop` step there |

A convergent reading says the steps that ran, with evidence, were the steps declared; it does not say the declaration was right, the inputs true, or the outcome appropriate (§8). An absent or divergent reading is a finding about *shape*, routed to the flow's owners for the companion pattern's triage (declare, exempt, investigate — or, for agentic flows, off-plan); it is not, by itself, a verdict that any step's evidence is bad.

**B7 — coverage ↔ evidence.** `dec.step_cert_digest` has a consumer beyond the auditor: the companion coverage method's optional *execution-evidence coverage* component (Gray 2026a, v1.1 §4.5) is the fraction of ND0/ND1 steps in a window whose spans carry a `dec.step_cert_digest` that verifies against the issuer's trust bundle — a coverage score for the certificate layer itself, computed from the same join. (Owner: FTC + DEC.) It measures how much of the deterministic majority is *carrying* evidence, not whether that evidence says anything good.

## 5. Verification

The reference verifier is offline and dependency-light. Procedure:

**1. Structural**: schema-validate every certificate; confirm canonical ordering and chain arithmetic (each `chain.prev` equals the JCS-canonical digest of its predecessor; run certificate signs the head and manifest).

**1b. Flow binding** (when `subject.flow` is present): `subject.step_id == subject.flow.step`; the run certificate's flow identity and `trace_id`, when present, agree with every step certificate's; each manifest entry's `flow_step` equals its certificate's `subject.flow.step`; if `subject.trace_id` is present and `subject.run_id` differs from it, the certificate asserts that an explicit run id was declared, which the verifier records as an informational note (`explicit-run-id`) rather than a failure, since the trigger span that would confirm it is not among the verifier's inputs. When a flow registry is supplied to the verifier (an optional input), the referenced flow version must exist in it and the declared step must exist in that flow; `method.digest` must equal the declared step's `method.digest` for ND0/ND1 (B5); and the certificate's class must not be more deterministic than the declared `nd_class` (a less deterministic class is recorded as an informational `class-downgrade` note). Mismatch is a finding `flow-binding-mismatch` (with the reason: step id, run binding, flow not found, method digest, or class); without a registry the registry half of the step is reported as *unchecked*, never as passed.

**2. Signatures**: verify Ed25519 signatures against the issuer's published keys (`key_id` supports rotation; key provenance per §6).

**3. Disclosure checks** (when payloads are provided): recompute salted commitments per field; mismatch is a finding naming the field.

**4. Replay** (ND0, when method + inputs are provided): execute the method digest's artifact in the declared deterministic-runtime profile; require bit-equality with the output commitment. ND1 *tolerance replay*: re-run selection; require membership in the committed candidate set (and, where declared, agreement statistics). ND2/ND3: no replay claim is evaluated — the verifier instead validates the conformance report's own signatures and freshness window.

**5. Verdict**: per-step {verified-replayed | verified-attested | disclosed-mismatch | chain-broken | signature-invalid | flow-binding-mismatch}, plus a run verdict that is the weakest step verdict on the audited path. A run verdict may additionally report **conformance** against the declared flow (§6.4) when a flow registry is supplied; conformance is reported separately from the evidence verdict and never upgrades it. A divergent run with intact evidence is still a verified run that went off-plan; a convergent run with a broken signature is still unverified.

Verification cost is intentionally asymmetric: chain-and-signature checking is milliseconds per run and can be continuous (an internal risk function verifying every Nth transaction); replay is on-demand, for disputes and sampled audits. Step 1b adds a handful of string comparisons per certificate, plus one registry lookup per flow version when a registry is supplied; it sits on the continuous side of the asymmetry.

<img src="figures/fig2-dataflow.svg" style="display:block;margin:12pt auto 3pt;width:96%"/>
<p style="text-align:center;font-size:9pt;color:#444">Figure 2 — Issuance and verification dataflow. The policy gate sits at issuance, inside the operator boundary, so certificates that should not exist are never born; the verifier is offline and needs only certificates, the trust bundle, and — on demand — disclosures and method artifacts.</p>

## 6. Trust Model

### 6.1 Attestation replaces reputation

When agents compose third-party skills, the prevailing trust signal is reputational (ratings, brand). Reputation is gameable, cold-start-hostile, and — decisively — uninformative about the properties that matter in consequential domains. The DEC ecosystem instead grounds composition in **typed attestations**: signed claims from issuers with standing —

| Attestation | Claim | Natural issuer |
|---|---|---|
| `publisher_identity` | The skill is published by a verified legal entity | Identity authority |
| `method_correctness` | Method digest D implements stated procedure P (reviewed/tested/proved) | Certification authority, auditor |
| `regulatory_scope` | The skill complies with jurisdiction/regulation X and declares its authorized scope | Regulator or accredited auditor |
| `data_handling` | Data-handling commitments audited | Privacy auditor |
| `operational_history` | Aggregated verified-run statistics | Platform, from DEC verdicts |
| `flow_conformance` | Run R's realized step DAG was convergent with declared flow F@v — a claim about the *shape* of what ran, never about its correctness | Platform, from run certificates and the flow registry |

A brand-new skill with strong attestations is trustworthy on day one; a popular skill without them is merely popular. `operational_history` closes the loop attractively: because runs produce verifiable verdicts, track record itself becomes an *evidence-based* attestation rather than a review average. On-chain registries for trustless agent identity and validation (e.g., ERC-8004 [Ethereum 2026]) pursue the same replacement of reputation in a decentralized setting; DEC attestations are the off-chain, per-execution complement. `flow_conformance` is the newest row and the most easily over-read: it attests that a run stayed on its declared plan, in the same voice as `operational_history` attests a track record — a measured, evidenced statement about what happened, which says nothing about whether the plan, the method, or the outcome was right.

### 6.2 Compositional verification, down to the element

Because each derived data element in a multi-skill composition can carry (a reference to) the step certificate that produced it, trust composes: a complex assessment assembled from five vendors' skills is verifiable *per derivation*, and the end user's agent can require, mechanically, that every consequential figure it presents resolves to an ND0 certificate chain — trusting arithmetic, not brands. This is the pattern's answer to the cross-vendor trust problem that otherwise caps agent-ecosystem ambition in regulated domains.

### 6.3 Threat model, stated plainly

DECs as specified defend against: post-hoc tampering, selective omission, version misrepresentation, and the pervasive soft failure of *unorganized evidence*. The baseline assumes an **honest-but-auditable operator** — one who may err or be internally inconsistent but signs at execution time. A **malicious operator** who fabricates inputs before signing defeats commitment schemes as such; the hardening ladder is explicit: transparency-log anchoring (prevents rewriting), TEE issuance (binds signing to attested code), input commitments countersigned by the data source (prevents fabricated inputs), and, eventually, zk evidence types. Each rung is an evidence-type or profile within the same format, adopted per risk tier — the format does not change, the trust anchor does. A malicious operator can likewise fabricate `subject.flow` — label a step as the declared one when it was not; the ladder applies unchanged, and a countersignature of the binding by the flow registry (the registry attesting that flow F@v, step s, with method digest D, was the declaration in force at `issued_at`) is a further rung, left as a slot in the v0.2 trust bundle rather than specified here.

### 6.4 The declared flow as authorized plan

When a run executed a declared flow, the run certificate's manifest is the realized step DAG (§4.4, B6), and the companion pattern's conformance triad (Gray 2026b, §5) applies to it directly: the realized DAG is **convergent** when every manifest step is a declared step and their chain order is a topological order of the declared DAG; a declared step with no manifest entry — other than a branch not taken at a declared `choice` — is **absent**; a manifest step that is not a declared step, or a step certificate with no flow binding inside a flow-bound run, is **divergent**. The comparison needs the certificates and the declaration, nothing else, and is checkable by anyone who holds both.

For agentic executions the declared flow is the **authorized plan**: the set of steps the run was permitted to take. A divergent step is an *off-plan* execution — a tool call, a retrieval, a sub-agent dispatch that the reviewed flow did not name — found after the fact, with the same evidence standing as every other finding here: the off-plan step's own certificate, if one was issued, says what executed, and the manifest says where it sat. A `loop` step that ran past its declared `bound.max` is divergent or failed according to the flow's `on_exceed` (`flag` or `fail`): the certificate layer records the count; the flow decides what it means.

This is an after-the-fact statement about which steps ran, with evidence; it is not a pre-execution authorization and it says nothing about whether the plan was wise. A convergent run of a bad plan is a well-evidenced bad outcome, exactly as a certified execution of a wrong method is certified garbage (§8); the gate that decides whether a plan *may* run belongs before execution and is out of scope here (§7).

## 7. Reference Implementation

The companion repository ships, as of specification v0.2 (software release 0.2.0): the DEC JSON Schema (2020-12), now carrying the optional `subject.flow`, `subject.trace_id` and run-manifest `flow_step` fields of §4.1 and §4.4 under `dec_version: "0.2"`, with v0.1 certificates still accepted by the verifier (with a warning); a canonicalization/signing utility — as of v0.2, canonicalization uses an RFC 8785 library rather than the JCS-compatible subset the v0.1 tooling used, and the earlier subset and its caveat are recorded in the repository `CHANGELOG`; the **worked, actually-signed three-step example run** (ND0 limit calculation → ND2 constrained explanation → ND0 unit conversion), the cargo-load-margin run of §1.1, regenerated for v0.2 by the example generator with a fresh ephemeral key that was then discarded — it remains the canonical signed example and carries no flow binding, which is itself the demonstration that the binding is optional; a second signed run under `examples/flow-bound/`, generated and signed in the same pass: `quote-issue@2.0.0` with s4 (`methods/limits-check` 3.1.0, ND0) as a replayable certificate, s5 (`docs.render`, ND2) as an attestation, `subject.trace_id` set and `subject.run_id` equal to it, a run certificate whose manifest lists s1–s6 with `flow_step`, and the method artifact (`examples/methods/limits-check-3.1.0.json`, the `calc.v0` document whose sha256 the canonical descriptor carries, registered to the deterministic-runtime profile) and disclosure files that let s4 replay — so the unsigned illustration of §4.4 has a signed instance; a negative example, the flow-bound s4 certificate re-signed with `subject.flow.step` set to `s3`, which fails verification with `flow-binding-mismatch` and nothing else.

A reference verifier (`tools/verify_dec.py`) implements §5 steps 1–3 and step 1b, plus ND0 bit-replay for the bundled examples, with the optional `--flow-registry` input (a directory of `flow.spec` documents) that enables the registry half of step 1b and the conformance reading of §6.4, printed after and apart from the evidence verdict. A reference **issuing authority** (`tools/dec_authority.py`) provides key lifecycle (rotation, revocation) behind a provider interface intended for KMS/HSM custody, a Git-distributable trust-bundle format for verifiers (`dec-trust/0.2`, which adds an optional `flow_registries[]` entry so verifiers can resolve flow bindings offline), and an issuance-time policy gate that refuses an ND0 claim for any method not registered to a deterministic-runtime profile, moving §3's certification rule from a verification-time check to an issuance-time invariant (an authority pattern paralleling attestation-gated workload-identity issuance in SPIFFE/SPIRE and Sigstore's ephemeral-key Fulcio CA), and which is extended per binding B5: when a request carries `subject.flow`, the authority resolves the flow from its configured registry, refuses ND0/ND1 whose `method.digest` differs from the declared step's, refuses a class more deterministic than declared, and records a `class_downgrade` note when the class is less deterministic.

Architecture documentation (`docs/architecture.md`) has issuance and verification interactions that are governed `Interaction` documents in the companion `diagram.spec/v0.2` (`docs/diagrams/*.interaction.yaml`, bound to the nodes of the component topology and validated in CI by the companion validator's DG11 rule), replacing the v0.1 Mermaid sequence diagrams, alongside the component topology expressed as a governed `diagram.spec` document (`docs/diagrams/`, schema-validated in CI). A CI workflow verifies both examples (the flow-bound one with and without the registry), asserts the negative example fails for the stated reason, and exercises the full authority lifecycle (issue → rotate → revoke) on every commit — so the repository's own green check is a continuously re-validated certificate chain. Packaging (`pyproject.toml`), a `CHANGELOG`, and a `MIGRATION` note state what a v0.1 artifact needs to become v0.2 (the `dec_version` constant; every new field optional) and what still verifies unchanged. The flow-bound example demonstrates the binding and the conformance reading; it demonstrates nothing about the wisdom of `quote-issue`. Out of scope for v0.1, and marked as such: transparency-log integration, TEE issuance profile, VC envelope profile, and framework adapters (the wrapper API is specified; adapters for particular agent frameworks are invited contributions). Out of scope for v0.2 in addition: pre-execution plan verification, and the flow-registry countersignature of §6.3 (the trust bundle carries the key slot; the signed-index format is not yet specified).

**Specification status.** The normative artifacts are the versioned documents in the repository — the JSON Schema and the format and authority specifications — which evolve by versioned revision under the repository's governance. Paper versions (v0.x) describe the design; specification document versions (`dec_version`, `dec-trust/0.x`) are normative; software releases (`CITATION.cff`) follow semantic versioning and declare which specification version they implement. This paper describes v0.2 and is *provisional* in exactly that sense; revisions of the paper, when warranted, are published as new versions of the same Zenodo record, preserving the version chain, and — because the paper is deposited as a defensive publication — each revision adds disclosed subject matter and withdraws none.

## 8. Limitations

**A DEC certifies execution, not wisdom.** It proves the declared method ran on the committed inputs — never that the method is *correct*, the inputs *true*, or the outcome *appropriate*. Method quality lives in `method_correctness` attestations with their own issuers; garbage methods yield perfectly certified garbage. We consider stating this loudly to be part of the specification.

**Generative steps are attested, never certified.** No amount of formatting turns ND3 generation into a deterministic claim. The stability statistics bound behavior on probed scenarios only; distribution shift between probes and production is real and is why the attestation carries scenario digests and freshness windows rather than universal claims. Any vendor language implying certified determinism for open generation should be read against exactly this boundary.

**Determinism is an engineering discipline, not a checkbox.** ND0 status requires the restricted runtime (no ambient time, no network, pinned dependencies, controlled float semantics — cross-platform floating-point replay is a known reproducibility hazard and the runtime profile must pin it). The specification defines the profile; sloppy ND0 claims will fail replay, which is the system working, but operators should expect real engineering cost here. Vendor-reported demonstrations of bit-exact LLM inference on production GPUs [EigenCloud 2026] suggest the discipline can extend even to model forward passes — which would enlarge what ND0/ND1 can honestly claim — though we treat those results as promising rather than established.

**Key and issuer governance.** Signatures are only as good as key custody and issuer legitimacy. The reference implementation ships the operator-side half — key lifecycle with rotation and revocation behind a provider interface intended for KMS/HSM custody, and a trust-bundle format with validity windows — while issuer-accreditation ecosystems (who certifies the certifiers) remain an open institutional question the format can express but not solve.

**Overhead and adoption.** Per-step canonicalization+hash+sign is cheap (sub-millisecond scale per step, dominated by canonicalization of large payloads — mitigated by committing to payload digests computed streamwise); the *organizational* cost — registries, review of methods, probe cycles — is the true adoption tax, and is precisely the discipline regulated operators claim to want.

**Evidence status.** As with its companion paper, this is a specification-and-pattern contribution: its claims are architectural, and feasibility is demonstrated by the runnable, signed open example rather than by empirical benchmarks. Operational claims are deliberately absent; replication and adversarial analysis are invited.

**Flow binding is declared by the operator.** `subject.flow` asserts which declared step a certificate belongs to; the verifier checks internal consistency and, when a registry is supplied, the method digest, but cannot by itself prove the step *was* that business step rather than one labelled as such. Countersignature by the flow registry is the hardening rung (§6.3). The same holds of `subject.trace_id`: the certificate names a trace; it does not prove the trace was the run's.

**Conformance is not authorization.** The conformance reading of §6.4 is an after-the-fact statement about which steps ran, with evidence; it is not a pre-execution authorization and it says nothing about whether the plan was wise.

**Conformance over fan-in, partial success and compensation is under-specified.** The v0.2 reading compares a manifest in chain order to a declared DAG with `sync`, `async`, `fanout`, `choice` and bounded `loop` steps. Fan-in with partial success, compensating paths, and long-gap asynchronous completion strain both the declaration and the comparison; the companion publications say the same of the declaration side. We state the gap rather than pretend the current rule covers it; a run that exercises those shapes will produce findings a human must read.

## 9. Conclusion

The trust question for LLM agents in consequential domains will not be settled by better prompts or bigger evals, because those answer statistical questions and audits ask transactional ones. Hybrid agent workflows already contain a verifiable majority — the deterministic steps — and an honest boundary around the generative remainder. Deterministic Execution Certificates make both facts portable: certify the certifiable, attest the rest, chain everything, and let anyone check. The format is small, the cryptography is boring on purpose, and the specification is open. What it changes is the sentence an operator can say afterward — from "the model followed the rules" to "here is the proof of what executed" — which is the sentence the next decade of AI governance is going to require; and as of this revision the certificate can also carry the declared flow it executed under, so that "what executed" can be read against "what was declared" — still a statement of what ran, never of whether it should have.

## Revision history

- **v0.1 (July 2026).** Initial preprint, deposited as a defensive publication: the step-level evidence model keyed to nondeterminism level; the DEC format (canonical JSON, Ed25519, salted commitments, hash chain, run certificate); the verification procedure; the trust model; the reference implementation and issuing authority; limitations.
- **v0.2 (2026-10-10).** Terminology reconciled with the companion publications (§1.4; canonical table reproduced); "Relationship to companion work" added; optional `subject.flow` and `subject.trace_id` on step certificates and flow identity, `trace_id` and `flow_step` on the run certificate (§4.1, §4.4); the shared telemetry attribute namespace reproduced (§4.3); bindings B3–B7 stated normatively on the certificate side (§4.4); `quote-issue` worked illustration, unsigned (§4.4); verification step 1b and the `flow-binding-mismatch` verdict (§5); `flow_conformance` attestation type (§6.1); flow-binding fabrication added to the threat model (§6.3); §6.4 the declared flow as authorized plan; §7 updated to v0.2 (regenerated signed example, flow-bound example, `--flow-registry`, `dec-trust/0.2`, RFC 8785 library canonicalization, governed `Interaction` documents); limitations added (§8: flow binding is declared by the operator; conformance is not authorization; fan-in/partial success/compensation under-specified). No disclosure withdrawn; no limitation softened.

## Data & Code Availability

The agent-dec open specification, JSON Schema, signed worked examples (the cargo-load-margin run and, as of v0.2, the flow-bound `quote-issue` run), and reference verifier accompany this paper at https://github.com/azimuth-ink/agent-dec and are archived on Zenodo (concept DOI 10.5281/zenodo.21524087, resolving to the latest version). Code: Apache-2.0. Paper: CC0 1.0 (public-domain dedication), deposited as a defensive publication establishing prior art; version 0.2 adds disclosed subject matter and withdraws none.

## Acknowledgments

Drafting and specification development were assisted by Claude (Anthropic); all design decisions, claims, and errors are the author's.

## References

- C2PA (2026). *Content Credentials: C2PA Technical Specification, v2.3.* Coalition for Content Provenance and Authenticity.
- EigenCloud (2026). EigenAI: Bit-Exact Deterministic LLM Inference on GPUs. arXiv:2602.00182. Vendor-reported results.
- Ethereum community (2026). *ERC-8004: Trustless Agents* (draft standard).
- European Parliament and Council (2024). Regulation (EU) 2024/1689 (AI Act), record-keeping and logging provisions for high-risk AI systems.
- Gebru, T., et al. (2021). Datasheets for Datasets. *Communications of the ACM*, 64(12).
- Gray, J. (2026a). Flow-Based Telemetry Coverage: A Method for Measuring and Governing Observability by Business-Flow Consequence. Defensive publication, v1.0 (2026-07-17); v1.1 (2026) under the same concept DOI. Zenodo. Concept DOI 10.5281/zenodo.21415947; version DOI (v1.0) 10.5281/zenodo.21415948.
- Gray, J. (2026b). The Polymorphic Diagram: Binding Declared Business Flows to Runtime Telemetry in Governed Architecture-as-Code. Preprint, v1.1 (2026-07-24); v1.2 (2026) under the same concept DOI. Zenodo. Concept DOI 10.5281/zenodo.21524592; version DOI (v1.1) 10.5281/zenodo.21524593. Companion specification and tooling (Polydiagram): concept DOI 10.5281/zenodo.21524083; https://github.com/azimuth-ink/polydiagram.
- He, and Yu (2026). OpenKedge: Intent-to-Execution Evidence Chains for Governed Agent Execution. arXiv:2604.08601.
- Kao, L. (2025). Constant-Size Cryptographic Evidence Structures for Regulated AI Workflows. arXiv:2511.17118.
- Lamb, C., Zacchiroli, S. (2022). Reproducible Builds: Increasing the Integrity of Software Supply Chains. *IEEE Software*, 39(2).
- Mitchell, M., et al. (2019). Model Cards for Model Reporting. *ACM FAT\*.*
- Murphy, G.C., Notkin, D., Sullivan, K.J. (2001). Software Reflexion Models: Bridging the Gap Between Design and Implementation. *IEEE Transactions on Software Engineering*, 27(4).
- NexArt / Artnames Ltd (2026). *Certified Execution Records: CER Protocol, Public Specification Draft v1.* docs.nexart.io.
- Newman, Z., Meyers, J.S., Torres-Arias, S. (2022). Sigstore: Software Signing for Everybody. *ACM CCS.*
- NIST (2023). *Artificial Intelligence Risk Management Framework (AI RMF 1.0).*
- OpenTelemetry Authors. *OpenTelemetry Specification and Semantic Conventions.* opentelemetry.io.
- RFC 8785 (2020). JSON Canonicalization Scheme (JCS).
- Rhodes, and Kang (2026). Proof of Execution: Runtime Verification for Governed AI Agent Actions. arXiv:2607.05397.
- Sharif, R. (2026). *Agent Audit Trail.* IETF Internet-Draft draft-sharif-agent-audit-trail-00; individual submission, expires September 2026.
- SLSA: Supply-chain Levels for Software Artifacts, v1.0. slsa.dev.
- SPIFFE Project. *SPIFFE/SPIRE: Secure Production Identity Framework for Everyone.* spiffe.io.
- Stone, B. (2026). *Agentic Integrity Verification Standard (AIVS).* IETF Internet-Draft draft-stone-aivs-00; individual submission.
- Torres-Arias, S., et al. (2019). in-toto: Providing Farm-to-Table Guarantees for Bits and Bytes. *USENIX Security Symposium.*
- W3C (2021). *Trace Context.* W3C Recommendation (Level 1).
- W3C (2025). *Verifiable Credentials Data Model 2.0.* W3C Recommendation.
- W3C (2013). *PROV-DM: The PROV Data Model.* W3C Recommendation.
- Zhou, Z. (2026). Governing Dynamic Capabilities: Cryptographic Binding and Reproducibility Verification for AI Agent Tool Use. arXiv:2603.14332.
