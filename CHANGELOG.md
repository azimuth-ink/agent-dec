# Changelog

All notable changes to this repository are documented here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the software
follows [Semantic Versioning](https://semver.org/). Specification versions
(`dec_version`, `dec-trust/0.x`) and paper versions are tracked in the entries
that change them — see the README's "Versioning" section for the three-track
story.

## [Unreleased]

- **Erratum 2026-11-05 (second pass; the ten under-specifications the runtime adapter exposed, S4 hand-back §6).** Specification text: spec/01 and the paper gain one sentence per item; `dec_version` stays `"0.2"`; the signed example set is byte-identical. Code, each with a test:
  - Verifier, conformance reading: the exit a `bound.on_exceed {outcome}` / `fail` provides is read *at the cap* — a loop step that is the run's last entry with count `max` and the run ending in that outcome has taken it (convergent by declaration; previously `absent`); an effect step whose attempts reach `attempts.max` and whose run then ends in its `on_exceed` outcome has taken that exit (the authority refuses attempt `max + 1`, so the former `> max` rule could never fire in a gated chain); readings above the bound unchanged.
  - Verifier, step 1d(a): an `allow` not followed by a step certificate for the same key and attempt is the informational note `authorization-unconsumed`.
  - Verifier + schema + authority: `manifest.steps` may be empty — a run whose only members are authorization evidence (first effect step denied) closes, is bound to the flow those members name (FB3 reads the evidence members when there are no step certificates), and reads `absent`.
  - Runtime adapter: an ND0 step that fails or times out without supplying the method's output (`StepFailed(outputs=…)` / `Timeout(outputs=…)`) is refused with `AdapterError` instead of being issued a replay claim that would verify `disclosed-mismatch`; `StepFailed.outputs_supplied`. `FlowRunner` closes a run that chained any member.
  - `docs/runtime-adapter.md`: "Six rules the first build left unstated".
- CI: `validate.yml` declares `shell: bash` (`-eo pipefail`) so piped assertions see the verifier's exit status (GitHub's undeclared-shell default masked it; first hosted run).
- CI: weekly `downstream.yml` (schedule + manual) installs flowtrace with this checkout and polydiagram@main as its companions and runs flowtrace's `make check`, then this repository's tests and diagram check — the mirror of flowtrace's `three-repo-latest` job (Wave 2 hand-back follow-up).

### 0.3.0-dev: runtime adapter (S4, 2026-10-31)

Specification unchanged (`dec_version` stays `"0.2"`, `dec-trust/0.2`);
the signed example set of paper §7 is byte-identical to 0.2.0. One commit
per unit, each revertible alone; decisions in `docs/adr/0001` … `0005`;
the API and file layout in `docs/runtime-adapter.md`.

- **R1 — `agent_dec.runtime` (`tools/runtime.py`).** `Recorder(authority,
  out_dir, *, flow, trace_id, task_grant, clock, environment)` with
  `step` (execute a callable, commit inputs/outputs with the
  `salted-jcs-sha256` scheme, write the disclosure files and the member
  file in the generator's layout, issue through the gate), `authorize`
  (the policy-decision record from a caller-supplied policy callable),
  `effect` (authorization → step → completion per attempt; `StepFailed`
  → `failed`, `Timeout`/`TimeoutError` → `unknown` with optional
  `reconcile(key)` before any retry; retries under one key up to
  `attempts_max`), `close` (the run certificate with `outcome`,
  `termination`, `terminated_at`, `via`, `completion_none`; the trust
  bundle beside it). Claims manifests pass through verbatim, or take
  their commitments from the chain. A `PolicyError` is surfaced and kept
  in `Recorder.refusals`; the one runtime rule: a denied effect step's
  callable is not executed. Non-JSON payloads are an `AdapterError`.
  `dump`, `step_stem`, `unique` and the per-field disclosure moved here
  from `make_example.py`, which imports them back (output unchanged).
- **R2 — `agent_dec.flow_runner` (`tools/flow_runner.py`).**
  `FlowRunner(descriptor, steps, recorder_factory).run(trigger_inputs)`:
  `next`/`choice`/`loop`, `on_fail {to | outcome, latch}`, `bound
  {max, on_exceed}` in all four forms (a hard cap; `flag` continues),
  `effect` + `attempts` through `Recorder.effect`, declared outcomes;
  closes with `via`/`outcome`/`termination`; its own refusals (undeclared
  edge, repeat off a loop step's cycle, latched re-entry) close the run
  `failed` with a note. `StepImpl`, `StepResult`, `RunResult`.
- **R3 — `agent_dec.adapters.langgraph`
  (`tools/adapters/langgraph_binding.py`).** `certified_node` and
  `certify_graph` wrap LangGraph nodes as steps (state in = inputs,
  delta out = outputs; effect nodes through the policy callable;
  `EffectNotCompleted` on deny/failed/unknown). Optional extra
  `agent-dec[langgraph]` pinned to `langgraph==0.2.60`; tests skip
  without it; one CI matrix leg installs it.
- **R4 — examples and CI.** `examples/runtime/run_quote_issue.py` (and
  `--degraded`), `examples/runtime/run_langgraph.py`,
  `tools/run_examples.sh`; `validate.yml` regenerates and verifies them
  (convergent under `--require-convergent`) and checks that no generated
  run is committed. The committed-examples schema sweep excludes
  `examples/runtime/`.
- **R5 — docs.** `docs/adr/0001-0005`, `docs/runtime-adapter.md`, this
  entry, the README section. `version` in `pyproject.toml` is not bumped
  (the author tags); `.zenodo.json` untouched.

## [0.2.0] — 2026-10-10

### 2026-10-25 — erratum (within 0.2.0)

- Paper and specs: eight sentence-level clarifications from the Wave 3 implementation notes (B9 reworded to name every declared degradation edge; `manifest.outcome` syntax; approvals location; child run certificates verify before B14 reads them; gate 2g checks the approval window; configuration-record keys). No schema, verifier or authority change.
- Vendored polydiagram validator refreshed from the S1 commit (`on_exceed {to}` targets count as DG13 targets); `docs/diagrams/SOURCE` updated. Schemas unchanged.

Implements DEC specification v0.2 (`dec_version: "0.2"`, `dec-trust/0.2`);
accepts v0.1 certificates and v0.1 trust bundles. Accompanies paper v0.2.
Migration notes for v0.1 artifacts: `MIGRATION.md`.

### 2026-10-14 — control-plane mechanics (revision of 2026-10-11 within v0.2; software stays 0.2.0)

Every new field is optional; every certificate valid before the revision
verifies unchanged (the legacy v0.1 fixture and the Wave 2 shapes are still
tested). Specification: `spec/01` *Changes within v0.2, revision of
2026-10-11*, `spec/02` gates 2f–2k; paper §3, §4.5, §4.6, §5, §6.1, §6.4, §7.
One commit per unit, in this order; each can be reverted alone.

- **D11 — declared degradation.** Run manifest `outcome`, `termination`
  (`completed | failed | cancelled | expired`), `terminated_at`, per-step
  `via` (`primary | on_fail`). Verifier conformance reading per binding B9:
  a `via: on_fail` entry is convergent iff the preceding step declares that
  edge (`on_fail.to`, or the `{to}` form of `bound.on_exceed` /
  `attempts.on_exceed`); a run ending in the outcome a step's declared
  `on_fail` names took that edge (downstream steps not absent); re-entry off
  every declared path from a `latch: true` target is divergent; an outcome
  outside the declared (or default five) outcomes is divergent; `termination`
  cancelled/expired leaves unrun steps not absent; without a manifest the
  latch and outcome rules have nothing to read and are not reported as
  passed. The realized line uses the paper's notation (`->s6`, `s6×2`).
  Authority closure takes `outcome`, `termination`, `terminated_at`, `via`
  (per step, or per occurrence of a repeated step) and refuses an outcome the
  flow does not declare (`outcome-undeclared`). Example
  `examples/flow-bound/variants/s5-degraded/`; reading negative
  `negative/latched-reentry/` (exit 2 under `--require-convergent`).
- **H4 — completion evidence and attempts.** Artifact `kind: completion`
  (`status: completed | failed | unknown | reconciled`, `outputs`,
  `external_ref_commitment?`), `subject.idempotency_key_commitment` and
  `subject.attempt_id` (present iff each other), manifest
  `steps[].completion: {status: none, reason}`. Chain members are every
  `*.dec.json` but `run.dec.json`, sorted by position; the chain walk and
  `head` cross kinds; `manifest.steps[]` lists step certificates only.
  Verifier 1d(d): completion with the same key/attempt or `completion: none`
  (else note `completion-missing`); attempt n > 1 needs attempt n−1's
  completion `failed | reconciled` (B17) else finding
  `retry-without-reconciliation`; the reading collapses attempts into one
  declared step and reads a count above `attempts.max` against `on_exceed`.
  Authority gate 2i (`complete_step`; refusals
  `retry-without-reconciliation`, `attempts-exceeded`,
  `completion-unmatched`; closure refuses `completion-missing` unless
  `completion_none={step_id: reason}`). Example `variants/s6-reconciled/`;
  negative `negative/retry-without-reconciliation/`.
- **D13 — hosted methods.** `method.kind: artifact | hosted` (default
  `artifact`); evidence type `configuration_record` with `replay: none`;
  hosted is never ND0 (schema). The verifier never replays a hosted method
  and validates the disclosed configuration record's digest; authority gate
  2j (ND1 hosted only for a record entered with profile `hosted`;
  `hosted-method`). Example `examples/hosted/`; the record
  `examples/methods/dispute-classifier-1.2.0.json` (the companion flow's
  `quote-dispute` s3, sha256 `24db113d…`).
- **D14 — gate authority.** No verifier rule (it is the companion validator's
  R14, binding B12); the reading notes a `block` reached by an edge from a
  step not declared ND0/ND1 as a divergence reason (`gate-authority: …`).
- **H5 — claims manifest.** `claims[]` on step certificates and attestations
  (`{kind: value | citation, ref: {step_id, path?}, commitment, rendered?}`).
  Verifier step 1c: `claim-unreferenced`, `claim-order`,
  `claim-commitment-mismatch`; a path-level claim is checked against the
  disclosed field's commitment `sha256(field salt ‖ JCS(field))` — the
  outputs disclosure file's optional `fields: {<pointer>: <salt>}` — and is
  UNCHECKED without it. Authority gate 2k copies claims verbatim. The
  flow-bound s5 carries the paper's manifest; negative
  `negative/claim-commitment-mismatch/`. D16 (erasure) needs no code: a
  deleted disclosure file leaves the chain verifiable with the field
  unchecked (tested).
- **H1 — authorization evidence.** Artifact `kind: authorization` = the
  policy-decision record (`decision_id`, `decision: allow | deny`,
  `reason?`, `policy_version`, `as_of`, `limits?` as an opaque sha256,
  `expiry?`, `approval_ref?`; `intended_inputs`), signed by a
  `policy_authorities[]` key (new `dec-trust/0.2` class) and chained before
  the effect step's certificate. Verifier 1d(a): `effect-without-authorization`
  (no preceding `allow` with the same key/attempt/intended inputs — a `deny`
  followed by a certificate is this finding), `authorization-expired`,
  `authorization-stale` (B16 with the declaration's `max_decision_age_s`,
  UNCHECKED without). A single `--pubkey` resolves `keys[]` only. Authority:
  `init_policy_authority` (a second key in the same process; CLI
  `init-policy-authority`), `authorize_step`, gate 2f. Nothing records how
  a decision is made. Negative `negative/effect-without-authorization/`.
- **H2 — human approval.** Attestation type `human_approval` (signed by an
  `approvers[]` key — new `dec-trust/0.2` class — committing to the intended
  action, with a validity window; not a chain member; supplied as
  `approvals/<digest hex>.json` beside the chain or via `--approvals`).
  Verifier 1d(b): `sod-violation` (B11; also for an approval that is not
  supplied, not a human_approval, digest-mismatched or unverifiable),
  `approval-payload-mismatch` (B15), `authorization-expired` (window);
  UNCHECKED without an approvals directory; the `method_correctness`
  inequality is UNCHECKED. Authority gate 2g (`authorize_step(...,
  approval=)`), `register_approver` (CLI `register-approver`),
  `MemoryKeyProvider`, `sign_approval`. Example `variants/s6-approval/`;
  negatives `negative/sod-violation/`, `negative/approval-payload-mismatch/`.
- **H3 — task grants and cancellation.** `subject.task_grant_commitment` on
  step certificates and evidence, `children[]` on a spawning certificate and
  on the manifest. Verifier 1d(c): B13 agreement across the run (a differing
  or missing value is `flow-binding-mismatch` with reason `grant`); manifest
  `children[]` must aggregate the certificates'; with `--runs-dir` and the
  declaration's `cancel_propagation_s`, a cancelled parent's children must be
  `cancelled | completed` within the window of the parent's `terminated_at`
  (else its `issued_at`), else `cancellation-not-propagated` and a divergent
  reading; UNCHECKED otherwise. Scope containment is not verified. Authority
  gate 2h (reason `grant`; `children` aggregated). Example
  `cancelled/{parent,child}/`; negative
  `negative/cancellation-not-propagated/{parent,child}/`.
- **Running example v2.1.0.** `examples/flow-bound/flows/quote-issue.flow.yaml`
  and the test fixture are canon §7.1 (sha256 `bcbf4315…`); the generator
  pins 2.1.0 and refuses another digest. Vendored
  `docs/diagrams/schemas/*.json` and `tools/vendor/validate_diagram.py` from
  `azimuth-ink/polydiagram@e768f1c`; typeset mirror header re-pinned. The
  whole signed set regenerated in one pass with three ephemeral keys
  (`examples/trust-bundle.json` carries `keys[]`, `policy_authorities[]`,
  `approvers[]` and is the verifier's default key material).
- **Verifier output.** Findings are `FINDING` lines beside the verdicts; the
  verdict set is unchanged; `RUN VERDICT: NOT CLEAN — evidence verified …`
  with exit **3** when findings exist and the evidence is intact (exit 1 =
  evidence failure, listing the findings too; exit 2 = `--require-convergent`
  unmet). New inputs `--approvals DIR`, `--runs-dir DIR`; `--disclosure`
  files may carry `fields`. Summary lines `claims (step 1c): …`, `effect
  evidence (step 1d): …`, `grants and children (step 1d(c)): …`.
- **Architecture documents.** Topology nodes `policy` and `approvers` with
  their edges; issuance interaction messages `authorize_step`,
  `sign_decision_record`, `decision_record`, `complete_step`,
  `completion_evidence` (22 messages); verification interaction messages
  `reference_integrity`, `load_approvals`, `load_children`,
  `effect_evidence` (17 messages); `docs/architecture.md` tables mirror them.
- **D15 (documentation only).** README and `docs/architecture.md` name the
  three effect-step span attributes `dec.authz_cert_digest`,
  `dec.completion_cert_digest`, `dec.approval_digest` (paper §4.3, spec/01);
  no emitter in this repository.
- **Skipped here:** DG13 (polydiagram/flowtrace), D16 (no code).

### Added — certificate format v0.2 (`spec/01-certificate-format.md`, `spec/schemas/dec.schema.json`)
- `dec_version` is an enum `["0.1", "0.2"]` in one schema; a `"0.1"` document may not carry any of the v0.2 fields (schema `if/then`), so "a v0.1 certificate carries no flow binding" is enforced, not assumed.
- Step certificate `subject.flow {id, version, step}` (optional): the declared `flow.spec` step the certificate is bound to (binding B4); `subject.trace_id` (optional, `^[0-9a-f]{32}$`): the W3C Trace Context trace id of the run's trigger span (binding B3; `run_id` defaults to it).
- Run certificate `subject.flow {id, version}` and `subject.trace_id` (optional); `manifest.steps[].flow_step` (optional) — present iff the step certificate is bound, so an entry without it inside a flow-bound run is a step that ran outside the declaration. `class` remains the only class field (no `nd_class` mirror).
- `additionalProperties: false` retained everywhere; every v0.1 certificate validates under the v0.2 schema (the retained v0.1 signed run is a test fixture, `tests/fixtures/legacy-v0.1/`).

### Added — verifier (`tools/verify_dec.py`)
- **Step 1b (flow binding)**: internal half FB1–FB3 without any registry (`subject.step_id == subject.flow.step`; run certificate's flow identity and `trace_id` agree with every step; manifest `flow_step` mirrors the certificates; `run_id != trace_id` is the informational note `explicit-run-id`); registry half FB4 with `--flow-registry DIR` (a directory of `*.flow.yaml`, repeatable) or a `dec-trust/0.2` bundle's `flow_registries[]` entry with a local `ref` (flow `id@version` resolves and declares the step; a declared `method.digest` equals the certificate's — binding B5; the issued class is not more deterministic than a declared `nd_class`, a less deterministic class being the note `class-downgrade`). Without a registry the registry half is reported **UNCHECKED**, never passed. Any violation is the per-step verdict `flow-binding-mismatch` with its reason (`step-id` | `run-binding` | `flow-not-found` | `method-digest` | `class`).
- **Conformance reading** (binding B6): with a resolved flow, the manifest's `flow_step` sequence is read against the declared step DAG (`next` with the linear default; `loop` back-edges; `choice` branches not taken are not absent) and reported as `convergent` | `divergent(...)` | `absent(...)` | `failed-run(...)` (a `loop` past `bound.max` with `on_exceed: fail`), printed **after** the evidence verdict under its own heading; it never changes the evidence verdict or exit code 1. `--require-convergent` exits 2 on a non-convergent reading with the evidence verdict unchanged.
- `dec_version "0.1"` accepted with a printed warning and verified under v0.1 rules; `--trust-bundle` accepts `dec-trust/0.1` and `dec-trust/0.2`; a bundle registry entry carrying `public_key_pem` without signed material is reported as unauthenticated registry content.
- Per-step verdict vocabulary from paper §5 (`verified-replayed | verified-attested | disclosed-mismatch | chain-broken | signature-invalid | flow-binding-mismatch`, plus `structural-invalid` for a document that is not a certificate at all); the RUN VERDICT names the weakest step verdict.
- Structural checks tightened: chain positions must be contiguous; every step certificate's `subject.run_id` must equal the run certificate's; the manifest length must equal the number of certificates; a manifest entry's `class` must match its certificate; unreadable JSON is a finding, not a crash.
- `--disclosure DIR`, `--methods DIR` (defaults: `<dir>/disclosure`; `<dir>/methods` else `examples/methods`); `--pubkey` defaults to `issuer-pubkey.pem` in `--dir`, its parent, or `examples/`.
- The mini deterministic runtime (`calc.v0`) gained the procedure shapes of the flow-bound example (`limits-check`, `request-normalize`, `session-policy`, `rate-card-price`, `notification-envelope`).

### Added — issuing authority (`tools/dec_authority.py`, `spec/02-issuing-authority.md`)
- `Authority(store, method_registry, flow_registry=DIR)`; `issue_step(..., flow={id, version, step}, trace_id=..., reason=...)` keyword-only extensions (the v0.1 call shape still produces an unbound certificate). Gate **2b** (resolve the flow and step from the registry; refuse `flow-not-found`, including when the caller's `step_id` disagrees with `flow.step`), **2c** (binding B5: a declared `method.digest` must equal the request's; refuse `method-digest`), **2d** (refuse a class more deterministic than a declared `nd_class` — `class-upgrade`; accept a less deterministic class and append `class_downgrade {run_id, step_id, declared, issued, reason}` to the issuance log; an undeclared class is unconstrained), **2e** (`trace_id` copied; `run_id` defaults to it). `PolicyError` now carries a machine-readable `reason`.
- `issue_run` copies `flow_step` into every bound manifest entry and `subject.flow` / `subject.trace_id` into the run subject; refuses closure (`run-binding`) if bound certificates disagree on the flow or the trace.
- Issuance log `issuance-log.jsonl` in the state directory: `issued` (with the declaration file and its sha256 — the authority's view of "the declaration in force"), `class_downgrade`, `refused`, `run-closed`.
- Trust bundle format `dec-trust/0.2` with optional `flow_registries[] {id, ref, public_key_pem?}`; CLI `register-flows`.
- `tools/authority_demo.py` exercises, beside issue → rotate → revoke: an accepted flow-bound issuance verified from the bundle's registry alone (reading convergent), the `flow-not-found`, `method-digest` and `class-upgrade` refusals, a `class-downgrade` acceptance with its log note, and an ND1 issue of an undeclared step with no finding.

### Added — examples (regenerated, one fresh ephemeral key, discarded)
- `examples/` — the cargo-load-margin run regenerated as `dec_version "0.2"` with no flow binding (the canonical signed example; the binding is optional and this is the demonstration).
- `examples/flow-bound/` — the shared running example `quote-issue@2.0.0`: six step certificates with `subject.flow` and `subject.trace_id`, `run_id == trace_id`; s4 (`methods/limits-check` 3.1.0, declared ND0) replayable, s5 (declared ND2) attested; s1, s2, s3, s6 carry **runtime-assigned** ND0 (undeclared in the flow); run certificate with `subject.flow`, `subject.trace_id` and `flow_step` on every manifest entry. Issued through the reference authority, so s4's digest was checked against the declaration at issuance. `examples/flow-bound/flows/quote-issue.flow.yaml` is the canonical descriptor, byte-identical to the companion papers and repositories (`tests/fixtures/quote-issue.canon.yaml`).
- `examples/methods/limits-check-3.1.0.json` — the `calc.v0` artifact whose sha256 (`fad9362b…`) the canonical descriptor carries, byte-for-byte (asserted by the generator and the tests); four small `calc.v0` methods for the runtime-assigned steps.
- `examples/flow-bound/negative/` — the s4 certificate with `subject.flow.step = "s3"` re-signed with the same key, chain re-closed after it: fails verification with exactly one finding, `flow-binding-mismatch (step-id)`.

### Added — architecture documents
- `docs/diagrams/dec-issuance.interaction.yaml` and `dec-verification.interaction.yaml` (`diagram.spec/v0.2`, kind `Interaction`) bound to the nodes of `dec-components.topology.yaml` (now `diagram.spec/v0.2`, with the `flows` node and its two edges); validated in CI by the vendored polydiagram validator (DG11). The v0.1 Mermaid sequence diagrams in `docs/architecture.md` are replaced (resolution F).
- Vendored `docs/diagrams/schemas/{diagram,flow}.schema.json` and `tools/vendor/validate_diagram.py` from `azimuth-ink/polydiagram@9345577`, recorded in `docs/diagrams/SOURCE` with sha256s that `tools/check_topology.py` verifies.

### Added — packaging and hygiene
- `pyproject.toml` (hatchling; force-includes `tools/*.py` and `spec/schemas/dec.schema.json` into the `agent_dec` package; console scripts `dec-verify`, `dec-authority`, `dec-make-example`), `src/agent_dec/__init__.py`, `requirements-dev.txt` (pinned), `tests/` (pytest), CI matrix Python 3.10 and 3.12, `MIGRATION.md`, this changelog.
- `tools/typeset_paper.py` carries the header `# mirrored from azimuth-ink/polydiagram@9345577 — canonical copy lives there` (resolution G).

### Changed
- **Canonicalization is RFC 8785 via the `rfc8785` library** in the verifier, the authority and the generator (resolution H). Both signed examples are regenerated with it. The v0.1 tooling used a "JCS-compatible subset", whose docstring warning is retired here for the record: *"Note on canonicalization: digests and signatures use a JCS-compatible subset (UTF-8, sorted keys, minimal separators). Production implementations MUST use full RFC 8785; the subset is exact for this example's value types."* The subset was `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()`. It diverges from RFC 8785 on (a) floats with an integral value (`18600.0` — RFC 8785 serializes `18600`), (b) float exponents (`1e-07` vs `1e-7`), and (c) object keys outside the Basic Multilingual Plane (RFC 8785 orders keys by UTF-16 code units; Python sorts by code point). The v0.1 signed example's certificate bodies contain none of these, so its signatures and chain still verify under the library (kept as `tests/fixtures/legacy-v0.1/`); its v0.1 disclosure payloads did contain integral-valued floats, so those commitments do not recompute under RFC 8785 — see `MIGRATION.md`.
- `make_example.py` issues both runs through the reference authority (policy gate exercised at generation) and takes `--out`; the method artifacts are written as RFC 8785 bytes with no trailing newline.
- README: `--flow-registry`, the second example and its runtime-assigned classes, the negative example, the versioning story, interaction documents.

### Removed
- Three committed `.DS_Store` files (root, `examples/`, `paper/`); `.DS_Store` is now git-ignored.
- `docs/diagrams/diagram.schema.json` (v0.1 copy of unknown provenance) — replaced by the vendored, source-recorded `docs/diagrams/schemas/diagram.schema.json` (v0.2).

## [0.1.0] — 2026-07-19

Initial release: DEC format v0.1 (JSON Schema 2020-12), the signed three-step
cargo-load-margin example, the offline reference verifier (structural, chain,
signatures, disclosure, ND0 bit-replay), the reference issuing authority (key
lifecycle, `dec-trust/0.1`, ND0 policy gate), the governed component topology,
and the preprint (v0.1, deposited as a defensive publication).
