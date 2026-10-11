# Changelog

All notable changes to this repository are documented here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the software
follows [Semantic Versioning](https://semver.org/). Specification versions
(`dec_version`, `dec-trust/0.x`) and paper versions are tracked in the entries
that change them — see the README's "Versioning" section for the three-track
story.

## [Unreleased]

## [0.2.0] — 2026-10-10

Implements DEC specification v0.2 (`dec_version: "0.2"`, `dec-trust/0.2`);
accepts v0.1 certificates and v0.1 trust bundles. Accompanies paper v0.2.
Migration notes for v0.1 artifacts: `MIGRATION.md`.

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
