#!/usr/bin/env python3
"""Generate the worked signed examples (spec v0.2, revision 2026-10-11) with
three fresh ephemeral keys — the issuing authority's, the policy authority's
and an approver's — then discard them. The committed examples are
verifiable, not re-signable, which is the point. Never edit a generated
.dec.json by hand; re-run this generator instead. Every digest in the
examples is computed here; none is written by hand.

Run 1 — examples/ — the canonical signed example (no flow binding):
  s1  ND0  cargo load-margin calculation            -> replayable certificate
  s2  ND2  load-limit explanation (constrained gen) -> conformance attestation
  s3  ND0  kg-to-lb unit conversion                 -> replayable certificate

Run — examples/hosted/ (D13) — one ND1 step whose method.kind is hosted:
  the digest names a configuration record (examples/methods/dispute-
  classifier-1.2.0.json, entered with profile hosted), evidence
  configuration_record with replay none; never replayed. Unbound.

Run 2 — examples/flow-bound/ — the shared running example quote-issue@2.1.0,
bound to the declared flow (examples/flow-bound/flows/quote-issue.flow.yaml,
byte-identical to the canonical descriptor, sha256 FLOW_SHA256) and to a
trace id; run_id is the trace id (binding B3). Every step certificate carries
subject.flow and the run's task_grant_commitment (H3); the run certificate's
manifest lists s1-s6 with flow_step and via primary, outcome allow,
termination completed (D11).
  s1  ND0  request normalization            RUNTIME-ASSIGNED (undeclared in the flow)
  s2  ND0  session-policy evaluation         RUNTIME-ASSIGNED
  s3  ND0  rate-card pricing                 RUNTIME-ASSIGNED
  s4  ND0  methods/limits-check 3.1.0        DECLARED ND0 — digest checked at issuance (B5)
  s5  ND2  prompts/quote-document 1.0.0      DECLARED ND2 — attestation with the claims manifest (H5):
                                             a value claim on s4 /decision, a citation claim on s3
  s6  ND0  notification-envelope composition RUNTIME-ASSIGNED class; DECLARED effect step: authorization
                                             evidence (policy-decision record, H1) -> certificate ->
                                             completion evidence with an external_ref_commitment (H4)
The flow declares a nondeterminism class only for s4 and s5; the classes of
s1, s2, s3 and s6 are what this generator's runtime asserted and the issuing
policy accepted (paper §4.4).

Variants (each from its own generator function, droppable alone):
  flow-bound/variants/s5-degraded/   (D11) s5 fails; s6 via the latched on_fail edge; convergent
  flow-bound/variants/s6-reconciled/ (H4)  attempt 1 completes unknown -> reconciled; no attempt 2
  flow-bound/variants/s6-approval/   (H2)  the authorization cites a human_approval (approvals/<digest>.json)
  flow-bound/cancelled/{parent,child}/ (H3) s3 spawned a child; both cancelled within cancel_propagation_s

Negatives — flow-bound/negative/ — each fails with exactly its named finding
and nothing else (minted around the policy gate where the gate would refuse):
  negative/                              (v0.2) s4 bound to flow.step s3 -> flow-binding-mismatch (step-id)
  negative/latched-reentry/              (D11) re-entry after the latch -> divergent reading (exit 2 with --require-convergent)
  negative/claim-commitment-mismatch/    (H5)  wrong commitment on s5's value claim
  negative/effect-without-authorization/ (H1)  a deny followed by a certificate
  negative/sod-violation/                (H2)  approval signed with the certificate's own issuer key
  negative/approval-payload-mismatch/    (H2)  the input changed after approval
  negative/retry-without-reconciliation/ (H4)  attempt 2 after unknown with no reconciliation
  negative/cancellation-not-propagated/  (H3)  the child kept running (completed after the window)

Also written: the method artifacts (examples/methods/*.json, RFC 8785
canonical bytes, no trailing newline — limits-check-3.1.0.json is asserted
byte-for-byte against the digest the canonical descriptor carries), the
disclosure files (payload + salt; an outputs file may carry per-field salts
for path-level claims), the issuer public key (examples/issuer-pubkey.pem)
and the trust bundle (examples/trust-bundle.json: keys[],
policy_authorities[], approvers[] — what verifies the s6 evidence).

Canonicalization is RFC 8785 via the `rfc8785` library.
"""
import argparse
import base64
import json
import pathlib
import secrets
import shutil
import sys
import tempfile


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dec_authority import (Authority, AuthorityStore, MemoryKeyProvider, cert_digest, jcs, sha,  # noqa: E402
                           salted_commitment, sign_approval)
from verify_dec import resolve_pointer  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
IMAGE = sha(b"example-image")
LIMITS_CHECK_SHA256 = "fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6"
FLOW_ID, FLOW_VERSION = "quote-issue", "2.1.0"      # the canonical descriptor the flow-bound runs bind to
FLOW_SHA256 = "bcbf43158c31ab7b5ca5dde55de1fe48c81891eacc05def4f1d188a49beb148b"   # canon §7.1 bytes, incl. trailing newline
REPLAY = {"type": "replay_recipe", "detail": {"runtime_constraints": "det-runtime-profile-1", "replay": "bit"}}
DET_ENV = {"image_digest": IMAGE, "runtime": "det-runtime/1.4"}

# ---- reviewed, content-addressed method artifacts (calc.v0) ----
METHODS = {
    "cargo-load-margin-2.3.1": {
        "method_kind": "calc.v0", "procedure": "margin = payload_limit - current_load",
        "params": ["payload_limit", "current_load"], "output": "margin"},
    "kg-to-lb-1.0.0": {
        "method_kind": "calc.v0", "procedure": "pounds = round(kilograms * 2.20462, 1)",
        "params": ["kilograms"], "output": "pounds"},
    # the artifact behind the canonical descriptor's s4 digest (canon §3.1)
    "limits-check-3.1.0": {
        "method_kind": "calc.v0", "output": "decision", "params": ["limit", "exposure"],
        "procedure": "decision = 'approve' if exposure <= limit else 'refer'"},
    # runtime-assigned ND0 transforms of the quote-issue illustration (paper §4.4)
    "request-normalize-1.0.0": {
        "method_kind": "calc.v0", "output": "request", "params": ["sku", "quantity"],
        "procedure": "request = {'sku': sku.strip().upper(), 'quantity': int(quantity)}"},
    "session-policy-1.0.0": {
        "method_kind": "calc.v0", "output": "authorized", "params": ["session_valid", "role"],
        "procedure": "authorized = session_valid and role in ('customer', 'agent')"},
    "rate-card-price-1.0.0": {
        "method_kind": "calc.v0", "output": "price", "params": ["quantity", "unit_price"],
        "procedure": "price = round(quantity * unit_price, 2)"},
    "notification-envelope-1.0.0": {
        "method_kind": "calc.v0", "output": "envelope", "params": ["customer_ref", "document_id"],
        "procedure": "envelope = {'to': customer_ref, 'document_id': document_id, 'channel': 'email'}"},
}


# ---- configuration records of hosted methods (D13): entered beside the methods with profile `hosted` ----
# The record is the companion repository's quote-dispute s3 classifier (polydiagram examples/assured/):
# its sha256 is the method.digest a flow declaring the hosted step carries.
CONFIGURATION_RECORDS = {
    "dispute-classifier-1.2.0": {
        "model": "dispute-reasons", "provider": "example-vendor", "version": "2026-09",
        "template_digest": "sha256:7a1c0a0b4e3d5f6a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2"},
}
DISPUTE_CLASSIFIER_SHA256 = "24db113d0f7037ae997fd8f62675ec4c93db5dbab5217efc6deef8f0768a38d0"


def write_methods(methods_dir: pathlib.Path) -> dict:
    """Write every method artifact (and every hosted method's configuration
    record) as RFC 8785 bytes; return the method registry {digest: {profile,
    ref}} the authority's gate consults (det-runtime-profile-1 for the
    artifacts, hosted for the configuration records)."""
    methods_dir.mkdir(parents=True, exist_ok=True)
    registry = {}
    for name, doc in METHODS.items():
        data = jcs(doc)
        (methods_dir / f"{name}.json").write_bytes(data)
        ref = "methods/" + name.rsplit("-", 1)[0]
        registry[sha(data)] = {"profile": "det-runtime-profile-1", "ref": ref}
    for name, doc in CONFIGURATION_RECORDS.items():
        data = jcs(doc)
        (methods_dir / f"{name}.json").write_bytes(data)
        registry[sha(data)] = {"profile": "hosted", "ref": "methods/" + name.rsplit("-", 1)[0]}
    got = sha((methods_dir / "limits-check-3.1.0.json").read_bytes())
    if got != "sha256:" + LIMITS_CHECK_SHA256:
        raise SystemExit(f"limits-check-3.1.0.json digest {got} != canonical {LIMITS_CHECK_SHA256}")
    got = sha((methods_dir / "dispute-classifier-1.2.0.json").read_bytes())
    if got != "sha256:" + DISPUTE_CLASSIFIER_SHA256:
        raise SystemExit(f"dispute-classifier-1.2.0.json digest {got} != the companion flow's {DISPUTE_CLASSIFIER_SHA256}")
    return registry


def method_ref(methods_dir: pathlib.Path, name: str) -> dict:
    base, version = name.rsplit("-", 1)
    return {"ref": f"methods/{base}", "version": version, "digest": sha((methods_dir / f"{name}.json").read_bytes())}


def dump(path: pathlib.Path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True))


def step_stem(sid: str, attempt) -> str:
    """File stem of a step certificate and its disclosure files: `<sid>` for
    attempt 1 (or no attempt), `<sid>.attempt-<n>` for a retry — the
    verifier's disclosure lookup follows the same rule."""
    return sid if attempt in (None, 1) else f"{sid}.attempt-{attempt}"


def unique(path: pathlib.Path, written: set, *suffixes) -> pathlib.Path:
    """`path` unless this run already wrote it; then `<stem>.<suffix>.dec.json`
    for the first free suffix (a second completion for one attempt:
    `.reconciled`). Stale files from an earlier generation are overwritten."""
    if path.name not in written:
        return path
    base = path.name[:-len(".dec.json")]
    for sfx in suffixes:
        cand = path.with_name(f"{base}.{sfx}.dec.json")
        if cand.name not in written:
            return cand
    raise SystemExit(f"no free file name for {path}")


class RunWriter:
    """Issues steps (and, for effect steps, their evidence) through the
    authority and writes certificate + disclosure files for one run
    directory. Every member goes through the policy gate. File names:
    step-<stem>.dec.json, authorization-<stem>.dec.json,
    completion-<stem>[.<status>].dec.json, run.dec.json; disclosure/<stem>-
    inputs.json and -outputs.json; approvals/<digest>.json (H2)."""

    def __init__(self, auth: Authority, out: pathlib.Path, task_grant=None):
        self.auth, self.out = auth, out
        self.disclose = out / "disclosure"
        self.disclose.mkdir(parents=True, exist_ok=True)
        self.certs = []          # step certificates, in chain order
        self.members = []        # every chain member (step certificates and evidence), with its file name
        self._intended = {}      # (step_id, attempt) -> (inputs commitment, salt) fixed by an authorization
        self.task_grant = task_grant   # H3: the run's task_grant_commitment, carried by every member issued here

    def _grant(self, kw: dict) -> dict:
        if self.task_grant is not None and "task_grant" not in kw:
            kw["task_grant"] = self.task_grant
        return kw

    @property
    def written(self) -> set:
        return {n for n, _ in self.members}

    def _write(self, member: dict, path: pathlib.Path):
        dump(path, member)
        self.members.append((path.name, member))

    def intend(self, step_id: str, in_payload, attempt=1) -> dict:
        """Commit to an effect step's intended inputs once: the approval (H2),
        the authorization (H1) and the step certificate carry the same
        commitment under the same salt."""
        if (step_id, attempt) not in self._intended:
            self._intended[(step_id, attempt)] = salted_commitment(in_payload)
        return self._intended[(step_id, attempt)][0]

    def approve(self, step_id, in_payload, approver, approver_id, *, not_before, not_after, attempt=1, subject=None):
        """A human_approval attestation (H2) signed with the approver's own
        key, committing to the intended action (the step's input payload);
        written beside the chain as approvals/<digest hex>.json, where
        decision.approval_ref will point."""
        if subject is not None and self.task_grant is not None:
            subject = {**subject, "task_grant_commitment": self.task_grant}
        doc = sign_approval(approver, approver_id, self.intend(step_id, in_payload, attempt), not_before, not_after, subject)
        (self.out / "approvals").mkdir(exist_ok=True)
        dump(self.out / "approvals" / f"{cert_digest(doc).split(':', 1)[1]}.json", doc)
        return doc

    def authorize(self, run_id, step_id, in_payload, *, decision="allow", policy_version=None, attempt=1, **kw):
        """Authorization evidence before an effect step (H1): the intended
        action's inputs are committed here (the same commitment and salt the
        step certificate will carry — the step's `inputs.commitment`) and the
        policy-decision record is chained, signed by the policy authority's
        key. `decision` allow | deny; `kw`: the other Authority.authorize_step
        keyword arguments (reason, limits, expiry, approval, flow, trace_id,
        idempotency_key, ...)."""
        sid = step_id or (kw.get("flow") or {}).get("step")
        in_c = self.intend(sid, in_payload, attempt)
        rec = self.auth.authorize_step(run_id, step_id, decision=decision,
                                       policy_version=policy_version or POLICY_VERSION, intended_inputs=in_c,
                                       attempt=attempt, **self._grant(kw))
        self._write(rec, unique(self.out / f"authorization-{step_stem(sid, attempt)}.dec.json", self.written, decision,
                                str(rec["chain"]["position"])))
        return rec

    def step(self, run_id, step_id, klass, method, in_payload, out_payload, environment, evidence,
             flow=None, trace_id=None, **kw):
        """`kw`: the revision 2026-10-11 keyword arguments of
        Authority.issue_step (claims, effect, idempotency_key, attempt, ...).
        An effect step authorized through authorize() reuses the inputs
        commitment the decision record committed to."""
        sid = step_id or (flow or {}).get("step")
        in_c, in_salt = self._intended.pop((sid, kw.get("attempt", 1)), (None, None))
        if in_c is None:
            in_c, in_salt = salted_commitment(in_payload)
        out_c, out_salt = salted_commitment(out_payload)
        cert = self.auth.issue_step(run_id, step_id, klass, method, in_c, out_c, environment, evidence,
                                    flow=flow, trace_id=trace_id, **self._grant(kw))
        stem = step_stem(cert["subject"]["step_id"], cert["subject"].get("attempt_id"))
        if f"step-{stem}.dec.json" in self.written:                # a repeated step (a re-entry): keep both
            stem = f"{stem}.{cert['chain']['position']}"
        dump(self.disclose / f"{stem}-inputs.json", {"payload": in_payload, "salt": in_salt})
        dump(self.disclose / f"{stem}-outputs.json", {"payload": out_payload, "salt": out_salt})
        self._write(cert, self.out / f"step-{stem}.dec.json")
        self.certs.append(cert)
        return cert

    def field_commitment(self, step_id: str, path: str, attempt=None) -> str:
        """Disclose a field of a step's committed output for a path-level
        claim (H5): a per-field salt is added to the outputs disclosure file
        (`fields: {<pointer>: <salt>}`) and the field's commitment
        sha256(salt ‖ JCS(field)) is returned."""
        fp = self.disclose / f"{step_stem(step_id, attempt)}-outputs.json"
        d = json.loads(fp.read_text())
        salt = secrets.token_hex(16)
        d.setdefault("fields", {})[path] = salt
        dump(fp, d)
        return sha(salt.encode() + jcs(resolve_pointer(d["payload"], path)))

    def complete(self, run_id, step_id, status, out_payload, external_ref=None, **kw):
        """Completion evidence after an effect step (H4): `out_payload` is
        committed (salted); `external_ref`, when given, is committed as
        external_ref_commitment. The payloads are not written as disclosure
        files — the reference verifier does not open completion commitments."""
        out_c, _ = salted_commitment(out_payload)
        ext_c = salted_commitment(external_ref)[0]["commitment"] if external_ref is not None else None
        member = self.auth.complete_step(run_id, step_id, status=status, outputs_commitment=out_c,
                                         external_ref=ext_c, **self._grant(kw))
        stem = step_stem(member["subject"]["step_id"], member["subject"].get("attempt_id"))
        self._write(member, unique(self.out / f"completion-{stem}.dec.json", self.written, status, str(member["chain"]["position"])))
        return member

    def close(self, run_id, agent_version, **closure):
        """`closure`: the revision 2026-10-11 keyword arguments of
        Authority.issue_run (outcome, termination, terminated_at, via,
        completion_none)."""
        run = self.auth.issue_run(run_id, agent_version, **closure)
        dump(self.out / "run.dec.json", run)
        self.run = run
        return run


POLICY_VERSION = sha(b"policy-bundle-2026-10")     # digest of the versioned policy artifact the decisions consulted


def cargo_run(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> str:
    """Run 1: the v0.1-era three-step example, unchanged in semantics."""
    w = RunWriter(auth, out)
    run_id = "r-" + secrets.token_hex(6)
    payload_limit, current_load = 18600.0, 14288.0
    margin = payload_limit - current_load
    w.step(run_id, "s1", "ND0", method_ref(methods_dir, "cargo-load-margin-2.3.1"),
           {"payload_limit": payload_limit, "current_load": current_load}, {"margin": margin},
           DET_ENV, REPLAY)
    w.step(run_id, "s2", "ND2",
           {"ref": "prompts/load-limit-explainer", "version": "1.2.0", "digest": sha(b"prompt-template-v1.2.0")},
           {"margin": margin, "context": "cargo-loading"},
           {"explanation": "This leg can accept up to 4312 kg of additional cargo; the limit is the certified "
                           "maximum payload minus the weight already loaded."},
           {"image_digest": IMAGE, "runtime": "agent-runtime/2.1",
            "model": {"id": "example-lm", "version": "2026-06",
                      "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 256}}},
           {"type": "conformance_report",
            "detail": {"contract": "ops-explainer.v1", "suite_digest": sha(b"golden-scenarios-v1"),
                       "probes": {"runs": 5, "agreement": 0.97}, "freshness": "2026-07-10"}})
    w.step(run_id, "s3", "ND0", method_ref(methods_dir, "kg-to-lb-1.0.0"),
           {"kilograms": margin}, {"pounds": round(margin * 2.20462, 1)}, DET_ENV, REPLAY)
    w.close(run_id, "ops-agent/0.9.0")
    return run_id


def hosted_run(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> str:
    """Run (D13) — examples/hosted/ — one ND1 step whose method is hosted: a
    vendor-hosted classifier assigning one reason from a fixed set. The
    certificate's method.digest is the sha256 of the configuration record
    (examples/methods/dispute-classifier-1.2.0.json), its evidence is
    configuration_record with replay none, and the verifier never attempts
    replay: attested by configuration provenance. Unbound (no flow)."""
    w = RunWriter(auth, out)
    run_id = "r-" + secrets.token_hex(6)
    record = method_ref(methods_dir, "dispute-classifier-1.2.0")
    record["kind"] = "hosted"
    reasons = ["pricing-error", "quantity-error", "duplicate", "other"]
    w.step(run_id, "s1", "ND1", record,
           {"quote_id": "q-8c21", "dispute_text": "The quantity on the quote is three; I ordered two."},
           {"reason": "quantity-error"},
           {"image_digest": IMAGE, "runtime": "agent-runtime/2.1",
            "model": {"id": "dispute-reasons", "version": "2026-09", "params": {"temperature": 0}}},
           {"type": "configuration_record",
            "detail": {"replay": "none", "record_digest": record["digest"],
                       "candidate_set_digest": sha(jcs(reasons))}})
    w.close(run_id, "dispute-agent/0.3.0", outcome="review", termination="completed")
    return run_id


def fl(step):
    return {"id": FLOW_ID, "version": FLOW_VERSION, "step": step}


S5_METHOD = {"ref": "prompts/quote-document", "version": "1.0.0", "digest": sha(b"prompt-template-quote-document-1.0.0")}
GEN_ENV = {"image_digest": IMAGE, "runtime": "agent-runtime/2.1",
           "model": {"id": "example-lm", "version": "2026-06",
                     "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 1024}}}
S5_ATTEST = {"type": "conformance_report",
             "detail": {"contract": "quote-document.v1", "suite_digest": sha(b"quote-document-golden-scenarios-v1"),
                        "probes": {"runs": 5, "agreement": 0.96}, "freshness": "2026-10-01"}}
S5_INPUTS = {"request": {"sku": "QT-1000", "quantity": 3}, "price": 449.97, "decision": "approve",
             "template": "quote-document.v1"}
S6_INPUTS = {"customer_ref": "cust-4471", "document_id": "doc-8c21"}
S6_OUTPUTS = {"envelope": {"to": "cust-4471", "document_id": "doc-8c21", "channel": "email"}}


def task_grant(trace_id: str, task: str = "quote") -> str:
    """The digest of the task grant {task_id, scope, expiry} a run executes
    under (H3). `scope` is itself a digest of the grant's resource and action
    constraints; the verifier sees only this digest and never the contents."""
    grant = {"task_id": f"task-{task}-{trace_id[:12]}",
             "scope": sha(f"scope:{FLOW_ID}:{task}".encode()),
             "expiry": "2026-12-31T23:59:59Z"}
    return sha(jcs(grant))


def idempotency_key(trace_id: str, step: str) -> str:
    """The salted commitment to the idempotency key under which the external
    system deduplicates the action (the key itself is never in a certificate)."""
    return salted_commitment(f"{FLOW_ID}:{trace_id}:{step}:notify")[0]["commitment"]


def s5_claims(w: RunWriter, decision_commitment=None) -> list:
    """The s5 claims manifest of paper §4.4 (H5): a value claim on s4's
    `/decision` (field commitment from the disclosure store, unless one is
    forced for a negative) and a citation claim on s3's whole output."""
    s3 = next(c for c in w.certs if c["subject"]["step_id"] == "s3")
    return [
        {"kind": "value", "ref": {"step_id": "s4", "path": "/decision"},
         "commitment": decision_commitment or w.field_commitment("s4", "/decision")},
        {"kind": "citation", "ref": {"step_id": "s3"}, "commitment": s3["outputs"]["commitment"]},
    ]


def common_steps(w: RunWriter, trace_id: str, methods_dir: pathlib.Path, *, claims=True, s5_fails=False,
                 wrong_claim=None):
    """s1-s5 of the flow-bound quote-issue run, every step bound (run_id None
    -> run_id = trace_id, gate 2e; step_id None -> set from flow.step, gate 2b).
      s1  ND0  request normalization            RUNTIME-ASSIGNED (undeclared in the flow)
      s2  ND0  session-policy evaluation         RUNTIME-ASSIGNED
      s3  ND0  rate-card pricing                 RUNTIME-ASSIGNED
      s4  ND0  methods/limits-check 3.1.0        DECLARED ND0 — digest checked at issuance (B5)
      s5  ND2  prompts/quote-document 1.0.0      DECLARED ND2 — attestation (conformance report)
    s5 carries the claims manifest of paper §4.4 (H5) unless `claims` is off;
    with `s5_fails` its committed output is the error the component reported
    (the degraded variant, D11)."""
    def nd0(step, name, inputs, outputs):
        w.step(None, None, "ND0", method_ref(methods_dir, name), inputs, outputs, DET_ENV, REPLAY,
               flow=fl(step), trace_id=trace_id)
    nd0("s1", "request-normalize-1.0.0", {"sku": " qt-1000 ", "quantity": "3"}, {"request": {"sku": "QT-1000", "quantity": 3}})
    nd0("s2", "session-policy-1.0.0", {"session_valid": True, "role": "customer"}, {"authorized": True})
    nd0("s3", "rate-card-price-1.0.0", {"quantity": 3, "unit_price": 149.99}, {"price": round(3 * 149.99, 2)})
    nd0("s4", "limits-check-3.1.0", {"limit": 250000, "exposure": 182500}, {"decision": "approve"})
    kw = {}
    if wrong_claim is not None:
        w.field_commitment("s4", "/decision")                     # the field IS disclosed; the claim lies about it
        kw["claims"] = s5_claims(w, decision_commitment=wrong_claim)
    elif claims:
        kw["claims"] = s5_claims(w)
    outputs = ({"error": "render-timeout", "document_id": None} if s5_fails else
               {"document_id": "doc-8c21", "summary": "Quote QT-1000 x3 at 449.97, approved within limits; valid 30 days."})
    w.step(None, None, "ND2", S5_METHOD, S5_INPUTS, outputs, GEN_ENV, S5_ATTEST, flow=fl("s5"), trace_id=trace_id, **kw)


def s6_effect(w: RunWriter, trace_id: str, methods_dir: pathlib.Path, *, attempt=1, decision="allow",
              completions=("completed",), inputs=None, key=None, expiry=None, **authz):
    """The s6 effect-step triple (H1 + H4): authorization evidence (the
    policy-decision record, signed by the policy authority) BEFORE the step,
    the step certificate (runtime-assigned ND0, notification-envelope
    composition; the send itself lies outside its committed boundary), and
    completion evidence AFTER it recording what the step reported — never
    that the customer received anything. `authz`: further authorize_step
    arguments (reason, limits, approval, ...)."""
    key = key or idempotency_key(trace_id, "s6")
    inputs = inputs or S6_INPUTS
    w.authorize(None, None, inputs, decision=decision, attempt=attempt, flow=fl("s6"), trace_id=trace_id,
                idempotency_key=key, expiry=expiry, **authz)
    if decision != "allow":
        return key
    w.step(None, None, "ND0", method_ref(methods_dir, "notification-envelope-1.0.0"), inputs,
           {"envelope": {"to": inputs["customer_ref"], "document_id": inputs["document_id"], "channel": "email"}},
           DET_ENV, REPLAY, flow=fl("s6"), trace_id=trace_id, effect=True, idempotency_key=key, attempt=attempt)
    s6_completions(w, trace_id, key, attempt, completions)
    return key


def s6_completions(w: RunWriter, trace_id: str, key: str, attempt: int, completions):
    for status in completions:
        payload = {"completed": {"delivered": True, "channel": "email"},
                   "failed": {"delivered": False, "error": "smtp-rejected"},
                   "unknown": {"error": "timeout", "elapsed_ms": 30000},
                   "reconciled": {"delivered": True, "channel": "email", "queried": "by idempotency key"}}[status]
        ext = {"message_id": "msg-" + secrets.token_hex(6)} if status in ("completed", "reconciled") else None
        w.complete(None, None, status, payload, external_ref=ext, flow=fl("s6"), trace_id=trace_id,
                   idempotency_key=key, attempt=attempt)


def flow_bound_run(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Run 2 — examples/flow-bound/ — the shared running example bound to the
    declared flow and to a trace id; s5 with the claims manifest (H5), s6 as
    the effect-step triple (H1, H4); the manifest records outcome allow,
    termination completed and via primary on every entry (D11)."""
    trace_id = secrets.token_hex(16)
    w = RunWriter(auth, out, task_grant=task_grant(trace_id))
    common_steps(w, trace_id, methods_dir)
    s6_effect(w, trace_id, methods_dir, expiry=ten_minutes_from_now())
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def ten_minutes_from_now() -> str:
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")


def degraded_run(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Variant (D11) — variants/s5-degraded/ — s5 fails and the run takes its
    declared, latched on_fail edge to s6: the customer is notified without
    the rendered document. The s5 attestation records the failed render; s6
    is reached via on_fail and the manifest says so; outcome allow,
    termination completed. Convergent by declaration (binding B9)."""
    trace_id = secrets.token_hex(16)
    w = RunWriter(auth, out, task_grant=task_grant(trace_id))
    common_steps(w, trace_id, methods_dir, claims=False, s5_fails=True)
    s6_effect(w, trace_id, methods_dir, inputs={"customer_ref": "cust-4471", "document_id": "none"})
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={"s6": "on_fail"})
    return trace_id, w.certs, run, w


def reconciled_variant(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Variant (H4) — variants/s6-reconciled/ — s6's attempt 1 completes
    `unknown` (the send timed out — a timeout is not evidence that a write
    failed), the external system is queried by the same idempotency key and
    a `reconciled` completion records its answer (the message was sent), and
    attempt 2 never runs. Outcome allow, termination completed."""
    trace_id = secrets.token_hex(16)
    w = RunWriter(auth, out, task_grant=task_grant(trace_id))
    common_steps(w, trace_id, methods_dir)
    s6_effect(w, trace_id, methods_dir, completions=("unknown", "reconciled"))
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


APPROVER_ID = "approver:a.example"


def approval_window():
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    return ((now - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"), (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))


def approval_variant(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path, approver) -> tuple:
    """Variant (H2) — variants/s6-approval/ — s6's authorization cites a
    human_approval attestation: the approver signed, with their own key
    (approvers[] in the trust bundle), the intended action with the same
    commitment the authorization and the certificate carry; the decision
    record references it by digest (approval_ref) and the attestation sits
    beside the chain under approvals/. The approval is an input to the
    decision, never a substitute for it."""
    trace_id = secrets.token_hex(16)
    w = RunWriter(auth, out, task_grant=task_grant(trace_id))
    common_steps(w, trace_id, methods_dir)
    nb, na = approval_window()
    appr = w.approve("s6", S6_INPUTS, approver, APPROVER_ID, not_before=nb, not_after=na,
                     subject={"run_id": trace_id, "flow": fl("s6")})
    s6_effect(w, trace_id, methods_dir, approval=appr, reason="approved by " + APPROVER_ID)
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def forge_authorization(f, template: dict, approval: dict, in_c: dict) -> dict:
    """A decision record citing `approval` for intended inputs `in_c`, chained
    and signed around gate 2g with the policy key (negatives only)."""
    rec = json.loads(json.dumps(template))
    rec["decision"]["approval_ref"] = cert_digest(approval)
    rec["decision"]["decision_id"] = "d-" + secrets.token_hex(6)
    rec["intended_inputs"] = in_c
    (f.out / "approvals").mkdir(exist_ok=True)
    dump(f.out / "approvals" / f"{cert_digest(approval).split(':', 1)[1]}.json", approval)
    return f.add(rec, "authorization-s6.dec.json", "authorization")


def negative_sod(auth: Authority, base, out: pathlib.Path, providers: dict, methods_dir: pathlib.Path):
    """Negative (H2) — negative/sod-violation/ — the approval is signed with
    the certificate's own issuer key (the authority's keys[] key, not an
    approver's): separation of duties broken. The approval-citing decision
    record is signed around gate 2g (the authority would refuse it:
    sod-violation); certificate, completion and run certificate go through
    the gate. The verifier must report exactly `sod-violation` and nothing
    else."""
    f = Forge(auth, base, out, providers)
    w = f.keep("step-s5.dec.json")
    trace_id = f.run_id
    key = base.certs[-1]["subject"]["idempotency_key_commitment"]
    in_c, in_salt = salted_commitment(S6_INPUTS)
    nb, na = approval_window()
    appr = sign_approval(providers["step"], "operator.example", in_c, nb, na, {"run_id": trace_id, "flow": fl("s6")})
    template = next(m for _, m in base.members if m.get("kind") == "authorization")
    forge_authorization(f, template, appr, in_c)
    w._intended[("s6", 1)] = (in_c, in_salt)
    w.step(None, None, "ND0", method_ref(methods_dir, "notification-envelope-1.0.0"), S6_INPUTS, S6_OUTPUTS,
           DET_ENV, REPLAY, flow=fl("s6"), trace_id=trace_id, effect=True, idempotency_key=key, attempt=1)
    s6_completions(w, trace_id, key, 1, ("completed",))
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def negative_payload(auth: Authority, base, out: pathlib.Path, providers: dict, methods_dir: pathlib.Path,
                     approver):
    """Negative (H2) — negative/approval-payload-mismatch/ — the input changed
    after approval: the approver approved the notification for one document
    (intended action A); the decision record, signed around gate 2g (the
    authority would refuse it: approval-payload-mismatch), cites that
    approval but commits to different intended inputs (B), and the step ran
    with B. Time-of-check/time-of-use, visible in the chain. The verifier
    must report exactly `approval-payload-mismatch` and nothing else."""
    f = Forge(auth, base, out, providers)
    w = f.keep("step-s5.dec.json")
    trace_id = f.run_id
    key = base.certs[-1]["subject"]["idempotency_key_commitment"]
    nb, na = approval_window()
    approved_c, _ = salted_commitment(S6_INPUTS)                                    # A: what the approver saw
    appr = sign_approval(approver, APPROVER_ID, approved_c, nb, na, {"run_id": trace_id, "flow": fl("s6")})
    changed = {"customer_ref": "cust-4471", "document_id": "doc-9f00"}                # B: what ran
    in_c, in_salt = salted_commitment(changed)
    template = next(m for _, m in base.members if m.get("kind") == "authorization")
    forge_authorization(f, template, appr, in_c)
    w._intended[("s6", 1)] = (in_c, in_salt)
    w.step(None, None, "ND0", method_ref(methods_dir, "notification-envelope-1.0.0"), changed,
           {"envelope": {"to": "cust-4471", "document_id": "doc-9f00", "channel": "email"}},
           DET_ENV, REPLAY, flow=fl("s6"), trace_id=trace_id, effect=True, idempotency_key=key, attempt=1)
    s6_completions(w, trace_id, key, 1, ("completed",))
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def cancelled_pair(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path, *, child_late=False) -> tuple:
    """Variant (H3) — cancelled/parent/ and cancelled/child/ — the parent run
    (s1-s3; s3 spawned a child run and records its run id and grant
    commitment in children[]) was cancelled: termination cancelled with
    terminated_at, no outcome, s4-s6 never ran. The child (its own chain
    under its own grant, unbound) was cancelled too, within
    cancel_propagation_s. With --runs-dir the verifier checks the child
    (binding B14). `child_late` builds the negative: the child's run
    certificate says completed, issued 120 s after the parent's cancellation
    (re-signed around the gate with that issued_at), so the verifier must
    report exactly `cancellation-not-propagated` and nothing else."""
    trace_id = secrets.token_hex(16)
    child_id = secrets.token_hex(16)
    child_grant = task_grant(child_id, "lookup")
    parent = RunWriter(auth, out / "parent", task_grant=task_grant(trace_id))
    common_prefix = [("s1", "request-normalize-1.0.0", {"sku": " qt-1000 ", "quantity": "3"}, {"request": {"sku": "QT-1000", "quantity": 3}}),
                     ("s2", "session-policy-1.0.0", {"session_valid": True, "role": "customer"}, {"authorized": True})]
    for step, name, i, o in common_prefix:
        parent.step(None, None, "ND0", method_ref(methods_dir, name), i, o, DET_ENV, REPLAY, flow=fl(step), trace_id=trace_id)
    parent.step(None, None, "ND0", method_ref(methods_dir, "rate-card-price-1.0.0"),
                {"quantity": 3, "unit_price": 149.99}, {"price": round(3 * 149.99, 2)}, DET_ENV, REPLAY,
                flow=fl("s3"), trace_id=trace_id, children=[{"run_id": child_id, "task_grant_commitment": child_grant}])
    # the child: a price-lookup agent dispatched by s3, unbound, one step, then cancelled with its parent
    child = RunWriter(auth, out / "child", task_grant=child_grant)
    child.step(child_id, "s1", "ND0", method_ref(methods_dir, "rate-card-price-1.0.0"),
               {"quantity": 3, "unit_price": 149.99}, {"price": round(3 * 149.99, 2)}, DET_ENV, REPLAY, trace_id=child_id)
    parent_run = parent.close(trace_id, "quote-agent/1.0.0", termination="cancelled")
    if not child_late:
        child.close(child_id, "lookup-agent/0.2.0", termination="cancelled")
    else:
        child_run = child.close(child_id, "lookup-agent/0.2.0", termination="completed")
        from datetime import datetime, timedelta, timezone
        late = (datetime.now(timezone.utc) + timedelta(seconds=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
        child_run["issued_at"] = late                                 # closed 120 s after the parent's cancellation
        child_run["manifest"]["terminated_at"] = late
        resign(child_run, auth.store.provider())                      # around the gate: the clock is not the authority's
        dump(out / "child" / "run.dec.json", child_run)
    return trace_id, parent.certs, parent_run, parent


def negative_reentry(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Negative (D11) — negative/latched-reentry/ — the run took s5's latched
    on_fail edge to s6 and then re-entered the primary path: s5 and s6 ran
    again (s6 as a new action under its own key). Every certificate is
    issued through the gate — the authority records edges, it does not
    enforce latches — so this is a reading negative, not a finding: the
    conformance reading is divergent (latched re-entry, and the repeats
    without a loop step), the evidence verdict is verified, and
    --require-convergent exits 2."""
    trace_id = secrets.token_hex(16)
    w = RunWriter(auth, out, task_grant=task_grant(trace_id))
    common_steps(w, trace_id, methods_dir, claims=False, s5_fails=True)
    s6_effect(w, trace_id, methods_dir, inputs={"customer_ref": "cust-4471", "document_id": "none"})
    w.step(None, None, "ND2", S5_METHOD, S5_INPUTS,
           {"document_id": "doc-8c21", "summary": "Quote QT-1000 x3 at 449.97, approved within limits; valid 30 days."},
           GEN_ENV, S5_ATTEST, flow=fl("s5"), trace_id=trace_id)
    s6_effect(w, trace_id, methods_dir, key=salted_commitment(f"{FLOW_ID}:{trace_id}:s6:notify:again")[0]["commitment"])
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={"s6": ["on_fail", "primary"]})
    return trace_id, w.certs, run, w


def negative_claim(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Negative (H5) — negative/claim-commitment-mismatch/ — the s5 claims
    manifest carries a wrong commitment on its value claim (a `/decision` the
    chain never committed). Gate 2k copies claims verbatim and reference
    integrity is the verifier's, so this run is minted through the gate like
    any other; the verifier must report exactly `claim-commitment-mismatch`
    and nothing else. Its own disclosure directory carries the s4 field salt
    so the path-level claim is checked, not left unchecked."""
    trace_id = secrets.token_hex(16)
    w = RunWriter(auth, out, task_grant=task_grant(trace_id))
    common_steps(w, trace_id, methods_dir, wrong_claim=salted_commitment("refer")[0]["commitment"])
    s6_effect(w, trace_id, methods_dir)
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def resign(cert: dict, provider) -> dict:
    """Sign a certificate AROUND the policy gate (negative examples only)."""
    unsigned = {k: v for k, v in cert.items() if k != "signature"}
    cert["signature"] = {"alg": "Ed25519", "value": base64.b64encode(provider.sign(jcs(unsigned))).decode()}
    return cert


class Forge:
    """Negative examples only: continue a run's chain by hand, signing
    around the policy gate on purpose, with the rest of the members and the
    run certificate issued through the gate as usual. `providers` maps a
    chain-member kind (step | completion | authorization) to the key that
    signs it. keep() copies a base run's first members byte-identical and
    hands the chain to `auth` as that run's state (the one place the
    generator reaches into the authority); add() forges one member; the
    returned RunWriter issues everything else through the gate."""

    def __init__(self, auth: Authority, base: RunWriter, out: pathlib.Path, providers: dict):
        self.auth, self.base, self.out, self.providers = auth, base, out, providers
        out.mkdir(parents=True, exist_ok=True)
        shutil.copytree(base.disclose, out / "disclosure", dirs_exist_ok=True)
        self.w = RunWriter(auth, out, task_grant=base.task_grant)

    def keep(self, upto_name: str) -> RunWriter:
        """Copy the base chain up to and including the member file `upto_name`."""
        names = [n for n, _ in self.base.members]
        for name, member in self.base.members[:names.index(upto_name) + 1]:
            shutil.copyfile(self.base.out / name, self.out / name)
            self.w.members.append((name, member))
            if "kind" not in member:
                self.w.certs.append(member)
        self._sync()
        return self.w

    def _sync(self):
        members = [m for _, m in self.w.members]
        self.auth._chains[self.run_id] = (len(members) + 1, cert_digest(members[-1]) if members else "genesis", members)
        if self.w.task_grant is not None:
            self.auth._grants[self.run_id] = self.w.task_grant

    @property
    def run_id(self) -> str:
        return self.w.members[0][1]["subject"]["run_id"]

    def add(self, member: dict, name: str, kind: str = "step") -> dict:
        """Chain `member` after the current members (position/prev
        recomputed), sign it with the kind's key around the gate, write it."""
        members = [m for _, m in self.w.members]
        member["chain"] = {"position": len(members) + 1, "prev": cert_digest(members[-1]) if members else "genesis"}
        resign(member, self.providers[kind])
        dump(self.out / name, member)
        self.w.members.append((name, member))
        if kind == "step":
            self.w.certs.append(member)
        self._sync()
        return member


def forge_s6(f: Forge, attempt: int, in_c=None) -> dict:
    """A copy of the base run's s6 certificate as attempt `attempt`, with the
    disclosure files of the new attempt written beside the base's."""
    base = json.loads(json.dumps(next(c for c in f.base.certs if c["subject"]["step_id"] == "s6")))
    stem_in = step_stem("s6", base["subject"]["attempt_id"])
    inputs = json.loads((f.base.disclose / f"{stem_in}-inputs.json").read_text())["payload"]
    outputs = json.loads((f.base.disclose / f"{stem_in}-outputs.json").read_text())["payload"]
    in_c, in_salt = in_c or salted_commitment(inputs)
    out_c, out_salt = salted_commitment(outputs)
    stem = step_stem("s6", attempt)
    dump(f.out / "disclosure" / f"{stem}-inputs.json", {"payload": inputs, "salt": in_salt})
    dump(f.out / "disclosure" / f"{stem}-outputs.json", {"payload": outputs, "salt": out_salt})
    base["subject"]["attempt_id"] = attempt
    base["inputs"], base["outputs"] = in_c, out_c
    return f.add(base, f"step-{stem}.dec.json", "step")


def negative_retry(auth: Authority, base: RunWriter, out: pathlib.Path, providers: dict, methods_dir: pathlib.Path):
    """Negative (H4) — negative/retry-without-reconciliation/ — a retry after
    `unknown` with no reconciliation. The reconciled variant's chain is kept
    up to attempt 1's `unknown` completion; attempt 2's authorization is
    issued through the gate, attempt 2's certificate is signed around gate 2i
    (the authority would refuse it: retry-without-reconciliation), its
    completion and the run certificate go through the gate. The verifier
    must report exactly `retry-without-reconciliation` on the attempt-2
    certificate and nothing else."""
    f = Forge(auth, base, out, providers)
    w = f.keep("completion-s6.dec.json")                          # s1-s5, authorization, s6 attempt 1, completion unknown
    trace_id = f.run_id
    key = base.certs[-1]["subject"]["idempotency_key_commitment"]
    inputs = json.loads((base.disclose / "s6-inputs.json").read_text())["payload"]
    rec = w.authorize(None, None, inputs, decision="allow", attempt=2, flow=fl("s6"), trace_id=trace_id, idempotency_key=key)
    forge_s6(f, 2, in_c=w._intended.pop(("s6", 2)))               # the inputs the attempt-2 decision committed to
    s6_completions(w, trace_id, key, 2, ("completed",))
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    assert rec["decision"]["decision"] == "allow"
    return trace_id, w.certs, run, w


def negative_deny(auth: Authority, base: RunWriter, out: pathlib.Path, providers: dict, methods_dir: pathlib.Path):
    """Negative (H1) — negative/effect-without-authorization/ — a `deny`
    followed by a step certificate. The flow-bound run's chain is kept up to
    s5; the policy authority's decision for s6 is deny (reason
    policy-unavailable: fail-closed, recorded), issued through the gate; the
    s6 certificate is then signed around gate 2f (the authority would refuse
    it: effect-without-authorization); its completion and the run
    certificate go through the gate. The verifier must report exactly
    `effect-without-authorization` on the s6 certificate and nothing else."""
    f = Forge(auth, base, out, providers)
    w = f.keep("step-s5.dec.json")
    trace_id = f.run_id
    key = base.certs[-1]["subject"]["idempotency_key_commitment"]
    w.authorize(None, None, S6_INPUTS, decision="deny", reason="policy-unavailable", attempt=1,
                flow=fl("s6"), trace_id=trace_id, idempotency_key=key)
    forge_s6(f, 1, in_c=w._intended.pop(("s6", 1)))
    s6_completions(w, trace_id, key, 1, ("completed",))
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def negative_run(auth: Authority, base: RunWriter, out: pathlib.Path, providers: dict):
    """examples/flow-bound/negative/ (the v0.2 negative): the s4 certificate
    with subject.flow.step = "s3" (subject.step_id stays "s4"), re-signed
    around gate 2b, written as step-s4.flow-step-s3.dec.json; s1-s3 are
    byte-identical copies; every later chain member (s5, the s6 authorization,
    s6, its completion) is re-chained and re-signed with its kind's key, and
    the run certificate is issued through the gate (the authority copies
    flow_step from the certificate). Disclosure files are copied so the run
    verifies with or without --disclosure examples/flow-bound/disclosure. The
    verifier must fail it with `flow-binding-mismatch` (reason step-id) and
    nothing else."""
    f = Forge(auth, base, out, providers)
    w = f.keep("step-s3.dec.json")
    names = [n for n, _ in base.members]
    bad = json.loads(json.dumps(base.members[names.index("step-s4.dec.json")][1]))
    bad["subject"]["flow"]["step"] = "s3"          # the lie: bound to s3 while step_id stays s4
    f.add(bad, "step-s4.flow-step-s3.dec.json", "step")
    for name, member in base.members[names.index("step-s4.dec.json") + 1:]:
        f.add(json.loads(json.dumps(member)), name, member.get("kind", "step"))
    w.close(f.run_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate the signed example runs with one fresh ephemeral key.")
    ap.add_argument("--out", default=str(ROOT / "examples"), help="examples directory (default: examples/)")
    args = ap.parse_args(argv)
    out = pathlib.Path(args.out)
    methods_dir = out / "methods"
    flows_dir = out / "flow-bound" / "flows"
    if not (flows_dir / "quote-issue.flow.yaml").exists():
        raise SystemExit(f"flow registry missing: {flows_dir / 'quote-issue.flow.yaml'} (the canonical descriptor is an input)")
    got = sha((flows_dir / "quote-issue.flow.yaml").read_bytes())
    if got != "sha256:" + FLOW_SHA256:
        raise SystemExit(f"quote-issue.flow.yaml {got} is not the canonical {FLOW_ID}@{FLOW_VERSION} descriptor ({FLOW_SHA256}); "
                         "copy its bytes, never retype them")

    # a regeneration replaces the whole set: remove the generated run directories (never flows/ or methods/)
    fb0 = out / "flow-bound"
    for stale in (out / "hosted", fb0 / "negative", fb0 / "variants", fb0 / "cancelled", fb0 / "disclosure", out / "disclosure",
                  fb0 / "approvals"):
        shutil.rmtree(stale, ignore_errors=True)
    for stale in list(out.glob("*.dec.json")) + list(fb0.glob("*.dec.json")):
        stale.unlink()
    registry = write_methods(methods_dir)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="dec-make-example-"))
    try:
        store = AuthorityStore(tmp / ".dec-authority")
        kid = store.init("operator.example")
        pkid = store.init_policy_authority("policy.operator.example")      # H1: the policy authority's key
        provider, policy_provider = store.provider(), store.policy_provider()
        approver = MemoryKeyProvider("a-2026-10")                          # H2: the approver's own key (ephemeral)
        store.register_approver(APPROVER_ID, approver.key_id, approver.public_pem())
        (out / "issuer-pubkey.pem").write_text(provider.public_pem())

        auth = Authority(store, registry, flow_registry=flows_dir)
        fb = out / "flow-bound"
        run_id = cargo_run(auth, out, methods_dir)
        hosted_id = hosted_run(auth, out / "hosted", methods_dir)
        trace_id, certs, run, fb_writer = flow_bound_run(auth, fb, methods_dir)
        negative_run(auth, fb_writer, fb / "negative", {"step": provider, "completion": provider, "authorization": policy_provider})
        providers = {"step": provider, "completion": provider, "authorization": policy_provider}
        # each unit's variant and negative from its own generator function: any one can be dropped alone
        variants = [("D11 s5-degraded", fb / "variants" / "s5-degraded", degraded_run(auth, fb / "variants" / "s5-degraded", methods_dir))]
        rec = reconciled_variant(auth, fb / "variants" / "s6-reconciled", methods_dir)
        variants.append(("H4 s6-reconciled", fb / "variants" / "s6-reconciled", rec))
        variants.append(("H2 s6-approval", fb / "variants" / "s6-approval",
                         approval_variant(auth, fb / "variants" / "s6-approval", methods_dir, approver)))
        variants.append(("H3 cancelled parent/child", fb / "cancelled", cancelled_pair(auth, fb / "cancelled", methods_dir)))
        negatives = [("D11 latched-reentry (reading)", fb / "negative" / "latched-reentry",
                      negative_reentry(auth, fb / "negative" / "latched-reentry", methods_dir)),
                     ("H4 retry-without-reconciliation", fb / "negative" / "retry-without-reconciliation",
                      negative_retry(auth, rec[3], fb / "negative" / "retry-without-reconciliation", providers, methods_dir)),
                     ("H5 claim-commitment-mismatch", fb / "negative" / "claim-commitment-mismatch",
                      negative_claim(auth, fb / "negative" / "claim-commitment-mismatch", methods_dir)),
                     ("H1 effect-without-authorization", fb / "negative" / "effect-without-authorization",
                      negative_deny(auth, fb_writer, fb / "negative" / "effect-without-authorization", providers, methods_dir)),
                     ("H2 sod-violation", fb / "negative" / "sod-violation",
                      negative_sod(auth, fb_writer, fb / "negative" / "sod-violation", providers, methods_dir)),
                     ("H2 approval-payload-mismatch", fb / "negative" / "approval-payload-mismatch",
                      negative_payload(auth, fb_writer, fb / "negative" / "approval-payload-mismatch", providers, methods_dir, approver)),
                     ("H3 cancellation-not-propagated", fb / "negative" / "cancellation-not-propagated",
                      cancelled_pair(auth, fb / "negative" / "cancellation-not-propagated", methods_dir, child_late=True))]
        # the trust bundle verifiers need: keys[] (step certificates, completions, run certificates) and
        # policy_authorities[] (authorization evidence); written last, after every key exists
        dump(out / "trust-bundle.json", store.trust_bundle())
        downgrades = [e for e in store.log_entries() if e["event"] == "class_downgrade"]
        refusals = [e for e in store.log_entries() if e["event"] == "refused"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)   # the ephemeral key dies here

    print(f"keys {kid} (authority), {pkid} (policy authority) and {approver.key_id} (approver), ephemeral, discarded; "
          f"public keys -> {out / 'issuer-pubkey.pem'}, {out / 'trust-bundle.json'}")
    print(f"run 1: {out}: cargo-load-margin run {run_id}: 3 step certificates + run certificate (no flow binding)")
    print(f"run 2: {fb}: {FLOW_ID}@{FLOW_VERSION} run {trace_id} (run_id == trace_id): "
          f"6 step certificates + run certificate, all bound")
    print(f"hosted (D13): {out / 'hosted'}: run {hosted_id}: one ND1 step, method.kind hosted, configuration_record evidence")
    print(f"negative: {fb / 'negative'}: s4 bound to flow.step s3, chain re-closed")
    for label, path, (tid, *_) in variants:
        print(f"variant {label}: {path}: run {tid}")
    for label, path, (tid, *_) in negatives:
        print(f"negative {label}: {path}: run {tid}")
    print(f"issuance log: {len(refusals)} refusal(s), {len(downgrades)} class_downgrade note(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
