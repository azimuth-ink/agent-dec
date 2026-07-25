# Deterministic Execution Certificates: Verifiable Evidence for Hybrid LLM-Agent Workflows

**Jeff Gray** — Independent — [ORCID 0009-0005-6796-6576](https://orcid.org/0009-0005-6796-6576) — [azimuth.ink](https://azimuth.ink)

*Preprint, v0.1 — July 2026. Intended for deposit on Zenodo as a defensive publication (CC0 1.0 public-domain dedication). Companion open specification and reference verifier: agent-dec (see Data & Code Availability).*

---

## Abstract

When an LLM agent acts in a regulated domain, "the model followed its instructions" is not an audit answer. Auditors, regulators, and downstream systems need a different statement: *this specific output was produced from these specific inputs by this specific, reviewed, versioned method* — and they need to be able to check it without trusting the operator's word. Yet agent executions are hybrid: some steps are genuinely deterministic (a limit calculation, a rules evaluation, a unit conversion), while others are irreducibly generative. Treating the whole run as an opaque LLM transaction throws away the verifiability the deterministic majority could provide; treating it as fully deterministic is a lie. This paper proposes the **Deterministic Execution Certificate (DEC)**: a signed, hash-chained, per-step evidence artifact for agent workflows. Each step in an agent run is classified by nondeterminism level (ND0 fully deterministic through ND3 open generation). ND0 steps receive *replayable certificates* — commitments to inputs, outputs, and the exact versioned method, such that a verifier can re-execute and confirm bit-for-bit correspondence. Generative steps receive *bounded-nondeterminism attestations*: provenance of the full generation configuration, the behavioral contract the component was certified against, and stability statistics from repeated conformance probing — an honest certificate of what can be certified, in place of a false certificate of determinism. Step certificates chain by hash into a run-level certificate, so an end-to-end agent transaction is verifiable step-by-step, and the boundary between computed and generated content is cryptographically explicit. We define the certificate format (canonicalized JSON, Ed25519 signatures, salted commitments for selective disclosure), the verification procedure, and the trust model (attestation issuers replacing reputation); we position DECs against supply-chain provenance (in-toto, SLSA), verifiable credentials, trusted execution, and zero-knowledge ML; and we state the limits plainly — a DEC proves the declared method executed, never that the method is right, and generative steps are attested, not certified. An open specification, JSON Schema, worked signed example, and reference verifier accompany the paper.

**Keywords:** LLM agents, auditability, attestation, provenance, verifiable computation, AI governance, determinism, hash chains, regulated industries, defensive publication, prior art

---

## 1. Introduction

### 1.1 Two sentences that sound alike and are not

Consider an operations agent that tells a flight dispatcher the aircraft can accept another 4,312 kg of cargo. There are two ways this number can have come to exist:

1. A language model, constrained by rules in its context, generated it.
2. A reviewed, versioned load-margin procedure — a small executable artifact the carrier's compliance function signed off on — executed on the aircraft's certified limits and current load, and the model merely *presented* the result.

To the dispatcher these look identical. To an auditor they are different universes. The first is defensible only statistically ("our evals show the model is usually right"); the second is defensible *transactionally* ("here is the procedure, its version, its inputs, and a proof this output follows"). Regulated industries have always demanded the second kind of answer for consequential computations, and emerging AI governance regimes are converging on the same demand: record-keeping and traceability obligations for high-risk AI systems (e.g., the EU AI Act's logging provisions; the NIST AI Risk Management Framework's emphasis on traceable, documented operation) presuppose that operators can reconstruct *what happened*, per transaction, with evidence.

The industry's current answer is uncomfortable. Agent platforms increasingly advertise "deterministic logic," but the phrase usually means *LLM-constrained rule-following* — the model is asked nicely to follow rules — which is precisely sentence (1) wearing sentence (2)'s clothes. Meanwhile, teams that do build genuine deterministic engines inside their agents have no standard way to *prove* which path produced a given output. The evidence exists in scattered logs; the claim is unverifiable by anyone outside the operator.

### 1.2 The observation this paper builds on

Real agent executions are **hybrid workflows**: a directed graph of steps in which classification, retrieval ranking, calculation, policy evaluation, and free generation interleave. The steps differ fundamentally in their *epistemic character*, and a useful evidence system must respect the difference instead of flattening it. We classify each step by **nondeterminism level**, ND0–ND3 — the index is the degree of nondeterminism the step admits:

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

- `method`: a content-addressed reference to the versioned executable artifact — a calculation DAG, a rules bundle, a prompt-template-plus-model configuration. The digest is of the *reviewed artifact*, so "which version ran" is not a deployment question but a hash.
- `class`: ND0–ND3, asserted by the component and validated at certification time (an ND0 claim is only accepted for methods from a restricted deterministic runtime — no clock, no network, no unseeded randomness; the specification defines the runtime constraints).
- `inputs` / `outputs`: the step's data boundary, canonicalized (RFC 8785 JSON Canonicalization) before hashing.
- `environment`: image digest and runtime identity; for ND1–ND3, the full generation configuration — model identity and version, temperature, top-p, seed if honored, context-assembly recipe.

Steps execute inside an ordinary agent framework; the certificate layer is a wrapper at step boundaries, not a new runtime. This matters for adoption: the claim is not "rebuild your agent," it is "your agent's deterministic islands are already there — start signing them."

A useful consequence of step-level classification: the larger the fraction of consequential outputs an architecture routes through ND0/ND1 methods, the larger the fraction of the run that carries full certificates rather than attestations — and the certificate layer makes that fraction *measurable and demonstrable*, with signed evidence, rather than a marketing claim.

## 4. The Certificate

### 4.1 Per-step DEC

```json
{
  "dec_version": "0.1",
  "subject": { "run_id": "r-7f3a…", "step_id": "s4", "class": "ND0" },
  "method":  { "ref": "workflows/cargo-load-margin", "version": "2.3.1",
               "digest": "sha256:9c1e…" },
  "inputs":  { "commitment": "sha256:5b0d…", "scheme": "salted-jcs-sha256" },
  "outputs": { "commitment": "sha256:e77a…", "scheme": "salted-jcs-sha256" },
  "environment": { "image_digest": "sha256:31af…", "runtime": "det-runtime/1.4" },
  "evidence": { "type": "replay_recipe",
                "detail": { "runtime_constraints": "det-runtime-profile-1", "replay": "bit" } },
  "chain":   { "position": 4, "prev": "sha256:aa90…" },
  "issuer":  { "id": "operator.example", "key_id": "k-2026-07" },
  "issued_at": "2026-07-18T21:04:11Z",
  "signature": { "alg": "Ed25519", "value": "…" }
}
```

Field-level rationale:

**Commitments, not payloads.** Inputs and outputs are salted hashes (`salted-jcs-sha256`: canonicalize, prepend per-field salt, hash). The certificate is thus publishable and PII-free; disclosure is a separate act — the operator reveals payload+salt to an authorized verifier, who recomputes the commitment. Selective disclosure per field follows from per-field salting. This borrows the commitment discipline of verifiable-credential practice without importing its full machinery.

**Method by digest.** The method reference resolves in a Git-authoritative registry; the digest binds the certificate to the exact reviewed content. Method *review* (who approved version 2.3.1, against what tests) is a separate attestation (§6) linkable by the same digest — separating "this ran" from "this was fit to run," which are different claims with different issuers.

**Evidence typed by level.** ND0: `replay_recipe` (deterministic-runtime profile + replay class). ND1: `selection_record` (the enumerated candidate set's digest and the selection features' commitment). ND2/ND3: `conformance_report` — reference to the behavioral contract the component holds, its certification suite results, and **stability statistics**: agreement/variance measured over M repeated probe executions of golden scenarios (the specification recommends M = 5 as a floor), reported with tolerances (e.g., intent-agreement ≥ 0.95, latency p95 bound). The attestation says, precisely: *this configuration, whose provenance is signed, was measured to behave within these bounds on these scenarios, at certification time and on the most recent probe cycle* — and says nothing stronger.

**Chain.** Each step certificate carries the digest of the previous certificate in a canonical topological order (fan-out handled by a Merkle node whose leaves are the parallel branches' head certificates). The **run certificate** signs the head, the run manifest (agent version, ordered step set), and wall-clock bounds. Tampering with any step — reordering, dropping the "inconvenient" one, substituting outputs — breaks the chain arithmetic. Optionally, run-certificate digests are appended to an external transparency log, at which point even the operator cannot silently rewrite history.

<img src="figures/fig1-chain.svg" style="display:block;margin:12pt auto 3pt;width:96%"/>
<p style="text-align:center;font-size:9pt;color:#444">Figure 1 — Step certificates hash-chain into a signed run certificate. The certified/attested boundary is itself part of the tamper-evident record: the nondeterminism level is signed, and the chain digest covers each signed certificate, so the chain protects the signatures too.</p>

### 4.2 What a run certificate lets you say

For a completed agent transaction, the holder can demonstrate to a verifier: the exact sequence of steps; for each, the exact versioned method and environment; which outputs are *computed* (ND0/ND1, replay-verifiable) versus *generated* (ND2/ND3, provenance-attested); that the consequential figure traces to an ND0 certificate; and that nothing was inserted, removed, or reordered after the fact. That is the auditor's sentence (2) from §1.1, made checkable.

## 5. Verification

The reference verifier is offline and dependency-light. Procedure:

1. **Structural**: schema-validate every certificate; confirm canonical ordering and chain arithmetic (each `chain.prev` equals the JCS-canonical digest of its predecessor; run certificate signs the head and manifest).
2. **Signatures**: verify Ed25519 signatures against the issuer's published keys (`key_id` supports rotation; key provenance per §6).
3. **Disclosure checks** (when payloads are provided): recompute salted commitments per field; mismatch is a finding naming the field.
4. **Replay** (ND0, when method + inputs are provided): execute the method digest's artifact in the declared deterministic-runtime profile; require bit-equality with the output commitment. ND1 *tolerance replay*: re-run selection; require membership in the committed candidate set (and, where declared, agreement statistics). ND2/ND3: no replay claim is evaluated — the verifier instead validates the conformance report's own signatures and freshness window.
5. **Verdict**: per-step {verified-replayed | verified-attested | disclosed-mismatch | chain-broken | signature-invalid}, plus a run verdict that is the weakest step verdict on the audited path.

Verification cost is intentionally asymmetric: chain-and-signature checking is milliseconds per run and can be continuous (an internal risk function verifying every Nth transaction); replay is on-demand, for disputes and sampled audits.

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

A brand-new skill with strong attestations is trustworthy on day one; a popular skill without them is merely popular. `operational_history` closes the loop attractively: because runs produce verifiable verdicts, track record itself becomes an *evidence-based* attestation rather than a review average. On-chain registries for trustless agent identity and validation (e.g., ERC-8004 [Ethereum 2026]) pursue the same replacement of reputation in a decentralized setting; DEC attestations are the off-chain, per-execution complement.

### 6.2 Compositional verification, down to the element

Because each derived data element in a multi-skill composition can carry (a reference to) the step certificate that produced it, trust composes: a complex assessment assembled from five vendors' skills is verifiable *per derivation*, and the end user's agent can require, mechanically, that every consequential figure it presents resolves to an ND0 certificate chain — trusting arithmetic, not brands. This is the pattern's answer to the cross-vendor trust problem that otherwise caps agent-ecosystem ambition in regulated domains.

### 6.3 Threat model, stated plainly

DECs as specified defend against: post-hoc tampering, selective omission, version misrepresentation, and the pervasive soft failure of *unorganized evidence*. The baseline assumes an **honest-but-auditable operator** — one who may err or be internally inconsistent but signs at execution time. A **malicious operator** who fabricates inputs before signing defeats commitment schemes as such; the hardening ladder is explicit: transparency-log anchoring (prevents rewriting), TEE issuance (binds signing to attested code), input commitments countersigned by the data source (prevents fabricated inputs), and, eventually, zk evidence types. Each rung is an evidence-type or profile within the same format, adopted per risk tier — the format does not change, the trust anchor does.

## 7. Reference Implementation

The companion repository ships: the DEC JSON Schema (2020-12); a canonicalization/signing utility; a **worked, actually-signed three-step example run** (ND0 limit calculation → ND2 constrained explanation → ND0 unit conversion) with its Ed25519 public key; a reference verifier (`tools/verify_dec.py`) implementing §5 steps 1–3 plus ND0 bit-replay for the bundled example; a reference **issuing authority** (`tools/dec_authority.py`) — key lifecycle (rotation, revocation) behind a provider interface intended for KMS/HSM custody, a Git-distributable trust-bundle format for verifiers, and an issuance-time policy gate that refuses an ND0 claim for any method not registered to a deterministic-runtime profile, moving §3's certification rule from a verification-time check to an issuance-time invariant (an authority pattern paralleling attestation-gated workload-identity issuance in SPIFFE/SPIRE and Sigstore's ephemeral-key Fulcio CA); architecture documentation with sequence and lifecycle diagrams (`docs/architecture.md`) and a component topology expressed as a governed diagram document in the companion Polydiagram diagram language (`docs/diagrams/`, schema-validated in CI); and a CI workflow that verifies the example and exercises the full authority lifecycle (issue → rotate → revoke) on every commit — so the repository's own green check is a continuously re-validated certificate chain. Out of scope for v0.1, and marked as such: transparency-log integration, TEE issuance profile, VC envelope profile, and framework adapters (the wrapper API is specified; adapters for particular agent frameworks are invited contributions).

**Specification status.** The normative artifacts are the versioned documents in the repository — the JSON Schema and the format and authority specifications — which evolve by versioned revision under the repository's governance. This paper describes v0.1 and is *provisional* in exactly that sense; revisions of the paper, when warranted, are published as new versions of the same Zenodo record, preserving the version chain.

## 8. Limitations

**A DEC certifies execution, not wisdom.** It proves the declared method ran on the committed inputs — never that the method is *correct*, the inputs *true*, or the outcome *appropriate*. Method quality lives in `method_correctness` attestations with their own issuers; garbage methods yield perfectly certified garbage. We consider stating this loudly to be part of the specification.

**Generative steps are attested, never certified.** No amount of formatting turns ND3 generation into a deterministic claim. The stability statistics bound behavior on probed scenarios only; distribution shift between probes and production is real and is why the attestation carries scenario digests and freshness windows rather than universal claims. Any vendor language implying certified determinism for open generation should be read against exactly this boundary.

**Determinism is an engineering discipline, not a checkbox.** ND0 status requires the restricted runtime (no ambient time, no network, pinned dependencies, controlled float semantics — cross-platform floating-point replay is a known reproducibility hazard and the runtime profile must pin it). The specification defines the profile; sloppy ND0 claims will fail replay, which is the system working, but operators should expect real engineering cost here. Vendor-reported demonstrations of bit-exact LLM inference on production GPUs [EigenCloud 2026] suggest the discipline can extend even to model forward passes — which would enlarge what ND0/ND1 can honestly claim — though we treat those results as promising rather than established.

**Key and issuer governance.** Signatures are only as good as key custody and issuer legitimacy. The reference implementation ships the operator-side half — key lifecycle with rotation and revocation behind a provider interface intended for KMS/HSM custody, and a trust-bundle format with validity windows — while issuer-accreditation ecosystems (who certifies the certifiers) remain an open institutional question the format can express but not solve.

**Overhead and adoption.** Per-step canonicalization+hash+sign is cheap (sub-millisecond scale per step, dominated by canonicalization of large payloads — mitigated by committing to payload digests computed streamwise); the *organizational* cost — registries, review of methods, probe cycles — is the true adoption tax, and is precisely the discipline regulated operators claim to want.

**Evidence status.** As with its companion paper, this is a specification-and-pattern contribution: its claims are architectural, and feasibility is demonstrated by the runnable, signed open example rather than by empirical benchmarks. Operational claims are deliberately absent; replication and adversarial analysis are invited.

## 9. Conclusion

The trust question for LLM agents in consequential domains will not be settled by better prompts or bigger evals, because those answer statistical questions and audits ask transactional ones. Hybrid agent workflows already contain a verifiable majority — the deterministic steps — and an honest boundary around the generative remainder. Deterministic Execution Certificates make both facts portable: certify the certifiable, attest the rest, chain everything, and let anyone check. The format is small, the cryptography is boring on purpose, and the specification is open. What it changes is the sentence an operator can say afterward — from "the model followed the rules" to "here is the proof of what executed" — which is the sentence the next decade of AI governance is going to require.

## Data & Code Availability

The agent-dec open specification, JSON Schema, signed worked example, and reference verifier accompany this paper at https://github.com/azimuth-ink/agent-dec and are archived on Zenodo (concept DOI 10.5281/zenodo.21524087, resolving to the latest version). Code: Apache-2.0. Paper: CC0 1.0 (public-domain dedication), deposited as a defensive publication establishing prior art.

## Acknowledgments

Drafting and specification development were assisted by Claude (Anthropic); all design decisions, claims, and errors are the author's.

## References

- C2PA (2026). *Content Credentials: C2PA Technical Specification, v2.3.* Coalition for Content Provenance and Authenticity.
- EigenCloud (2026). EigenAI: Bit-Exact Deterministic LLM Inference on GPUs. arXiv:2602.00182. Vendor-reported results.
- Ethereum community (2026). *ERC-8004: Trustless Agents* (draft standard).
- European Parliament and Council (2024). Regulation (EU) 2024/1689 (AI Act), record-keeping and logging provisions for high-risk AI systems.
- Gebru, T., et al. (2021). Datasheets for Datasets. *Communications of the ACM*, 64(12).
- He, and Yu (2026). OpenKedge: Intent-to-Execution Evidence Chains for Governed Agent Execution. arXiv:2604.08601.
- Kao, L. (2025). Constant-Size Cryptographic Evidence Structures for Regulated AI Workflows. arXiv:2511.17118.
- Lamb, C., Zacchiroli, S. (2022). Reproducible Builds: Increasing the Integrity of Software Supply Chains. *IEEE Software*, 39(2).
- Mitchell, M., et al. (2019). Model Cards for Model Reporting. *ACM FAT\*.*
- NexArt / Artnames Ltd (2026). *Certified Execution Records: CER Protocol, Public Specification Draft v1.* docs.nexart.io.
- Newman, Z., Meyers, J.S., Torres-Arias, S. (2022). Sigstore: Software Signing for Everybody. *ACM CCS.*
- NIST (2023). *Artificial Intelligence Risk Management Framework (AI RMF 1.0).*
- RFC 8785 (2020). JSON Canonicalization Scheme (JCS).
- Rhodes, and Kang (2026). Proof of Execution: Runtime Verification for Governed AI Agent Actions. arXiv:2607.05397.
- Sharif, R. (2026). *Agent Audit Trail.* IETF Internet-Draft draft-sharif-agent-audit-trail-00; individual submission, expires September 2026.
- SLSA: Supply-chain Levels for Software Artifacts, v1.0. slsa.dev.
- SPIFFE Project. *SPIFFE/SPIRE: Secure Production Identity Framework for Everyone.* spiffe.io.
- Stone, B. (2026). *Agentic Integrity Verification Standard (AIVS).* IETF Internet-Draft draft-stone-aivs-00; individual submission.
- Torres-Arias, S., et al. (2019). in-toto: Providing Farm-to-Table Guarantees for Bits and Bytes. *USENIX Security Symposium.*
- W3C (2025). *Verifiable Credentials Data Model 2.0.* W3C Recommendation.
- W3C (2013). *PROV-DM: The PROV Data Model.* W3C Recommendation.
- Zhou, Z. (2026). Governing Dynamic Capabilities: Cryptographic Binding and Reproducibility Verification for AI Agent Tool Use. arXiv:2603.14332.
