#!/usr/bin/env python3
"""Generate the worked signed examples (spec v0.2) with ONE fresh ephemeral
key, then discard the key. The committed examples are verifiable, not
re-signable — which is the point. Never edit a generated .dec.json by hand;
re-run this generator instead.

Run 1 — examples/ — the canonical signed example (no flow binding):
  s1  ND0  cargo load-margin calculation            -> replayable certificate
  s2  ND2  load-limit explanation (constrained gen) -> conformance attestation
  s3  ND0  kg-to-lb unit conversion                 -> replayable certificate

Run 2 — examples/flow-bound/ — the shared running example quote-issue@2.0.0,
bound to the declared flow (examples/flow-bound/flows/quote-issue.flow.yaml,
byte-identical to the canonical descriptor) and to a trace id; run_id is the
trace id (binding B3). Every step certificate carries subject.flow; the run
certificate's manifest lists s1-s6 with flow_step.
  s1  ND0  request normalization            RUNTIME-ASSIGNED (undeclared in the flow)
  s2  ND0  session-policy evaluation         RUNTIME-ASSIGNED (undeclared in the flow)
  s3  ND0  rate-card pricing                 RUNTIME-ASSIGNED (undeclared in the flow)
  s4  ND0  methods/limits-check 3.1.0        DECLARED ND0 — digest checked at issuance (B5)
  s5  ND2  prompts/quote-document 1.0.0      DECLARED ND2 — attestation (conformance report)
  s6  ND0  notification-envelope composition RUNTIME-ASSIGNED (undeclared in the flow)
The flow declares a nondeterminism class only for s4 and s5; the classes of
s1, s2, s3 and s6 are what this generator's runtime asserted and the issuing
policy accepted, and are the only class of record for those steps (paper
§4.4). Another runtime could issue them differently without any
declaration-side finding.

Negative example — examples/flow-bound/negative/ — a copy of run 2 in which
the s4 certificate carries subject.flow.step = "s3" (subject.step_id stays
"s4"), re-signed with the same key, with the chain after it re-closed (s5, s6
and the run certificate re-signed over the new digests; s1-s3 are byte-
identical copies). The issuing authority's gate 2b would refuse this
certificate, so it is signed around the gate on purpose: the verifier must
fail it with `flow-binding-mismatch` (reason step-id) and nothing else.

Both runs are issued through the reference authority (tools/dec_authority.py),
so the flow-bound run passed the issuance policy gate 2b-2e: s4's method
digest was checked against the declaration (binding B5) at issuance.

Also written: the method artifacts (examples/methods/*.json, RFC 8785
canonical bytes, no trailing newline — limits-check-3.1.0.json is asserted
byte-for-byte against the digest the canonical descriptor carries), the
disclosure files (payload + salt) enabling commitment checks and ND0 replay by
tools/verify_dec.py, and the issuer public key (examples/issuer-pubkey.pem,
shared by both runs).

Canonicalization is RFC 8785 via the `rfc8785` library (the v0.1 generator's
JCS-compatible subset is retired; see CHANGELOG).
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
from dec_authority import (Authority, AuthorityStore, cert_digest, jcs, sha,  # noqa: E402
                           salted_commitment)
from verify_dec import resolve_pointer  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
IMAGE = sha(b"example-image")
LIMITS_CHECK_SHA256 = "fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6"
FLOW_ID, FLOW_VERSION = "quote-issue", "2.0.0"      # the canonical descriptor the flow-bound runs bind to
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


def unique(path: pathlib.Path, *suffixes) -> pathlib.Path:
    """`path` unless it exists; then `<stem>.<suffix>.dec.json` for the first
    free suffix (a second completion for one attempt: `.reconciled`)."""
    if not path.exists():
        return path
    base = path.name[:-len(".dec.json")]
    for sfx in suffixes:
        cand = path.with_name(f"{base}.{sfx}.dec.json")
        if not cand.exists():
            return cand
    raise SystemExit(f"no free file name for {path}")


class RunWriter:
    """Issues steps (and, for effect steps, their evidence) through the
    authority and writes certificate + disclosure files for one run
    directory. Every member goes through the policy gate."""

    def __init__(self, auth: Authority, out: pathlib.Path):
        self.auth, self.out = auth, out
        self.disclose = out / "disclosure"
        self.disclose.mkdir(parents=True, exist_ok=True)
        self.certs = []          # step certificates, in chain order
        self.members = []        # every chain member (step certificates and evidence), with its file name

    def _write(self, member: dict, path: pathlib.Path):
        dump(path, member)
        self.members.append((path.name, member))

    def step(self, run_id, step_id, klass, method, in_payload, out_payload, environment, evidence,
             flow=None, trace_id=None, **kw):
        """`kw`: the revision 2026-10-11 keyword arguments of
        Authority.issue_step (effect, idempotency_key, attempt, ...)."""
        in_c, in_salt = salted_commitment(in_payload)
        out_c, out_salt = salted_commitment(out_payload)
        cert = self.auth.issue_step(run_id, step_id, klass, method, in_c, out_c, environment, evidence,
                                    flow=flow, trace_id=trace_id, **kw)
        stem = step_stem(cert["subject"]["step_id"], cert["subject"].get("attempt_id"))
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
                                         external_ref=ext_c, **kw)
        stem = step_stem(member["subject"]["step_id"], member["subject"].get("attempt_id"))
        self._write(member, unique(self.out / f"completion-{stem}.dec.json", status, str(member["chain"]["position"])))
        return member

    def close(self, run_id, agent_version, **closure):
        """`closure`: the revision 2026-10-11 keyword arguments of
        Authority.issue_run (outcome, termination, terminated_at, via,
        completion_none)."""
        run = self.auth.issue_run(run_id, agent_version, **closure)
        dump(self.out / "run.dec.json", run)
        self.run = run
        return run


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


def flow_bound_run(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Run 2: the flow-bound quote-issue run, every step bound; run_id ==
    trace_id. The manifest records outcome allow, termination completed and
    via primary on every entry (D11)."""
    w = RunWriter(auth, out)
    trace_id = secrets.token_hex(16)

    def nd0(step, name, inputs, outputs):
        # run_id None -> run_id = trace_id (gate 2e); step_id None -> set from flow.step (gate 2b)
        w.step(None, None, "ND0", method_ref(methods_dir, name), inputs, outputs, DET_ENV, REPLAY,
               flow=fl(step), trace_id=trace_id)

    # s1 — runtime-assigned ND0: request normalization (undeclared in the flow)
    nd0("s1", "request-normalize-1.0.0", {"sku": " qt-1000 ", "quantity": "3"},
        {"request": {"sku": "QT-1000", "quantity": 3}})
    # s2 — runtime-assigned ND0: session-policy evaluation (undeclared)
    nd0("s2", "session-policy-1.0.0", {"session_valid": True, "role": "customer"}, {"authorized": True})
    # s3 — runtime-assigned ND0: rate-card pricing (undeclared)
    nd0("s3", "rate-card-price-1.0.0", {"quantity": 3, "unit_price": 149.99}, {"price": round(3 * 149.99, 2)})
    # s4 — DECLARED ND0, methods/limits-check 3.1.0: digest checked against the flow at issuance (B5)
    nd0("s4", "limits-check-3.1.0", {"limit": 250000, "exposure": 182500}, {"decision": "approve"})
    # s5 — DECLARED ND2: document generation, attested (conformance report), never certified. Its claims
    #      manifest (H5): the rendered document states the limits decision (a value claim on s4's
    #      `/decision` field, by that field's commitment) and cites the priced quote (a citation claim on
    #      s3's committed output). The verifier checks the pointers and digests; it never reads the document.
    w.step(None, None, "ND2", S5_METHOD,
           {"request": {"sku": "QT-1000", "quantity": 3}, "price": 449.97, "decision": "approve",
            "template": "quote-document.v1"},
           {"document_id": "doc-8c21", "summary": "Quote QT-1000 x3 at 449.97, approved within limits; valid 30 days."},
           GEN_ENV, S5_ATTEST, flow=fl("s5"), trace_id=trace_id, claims=s5_claims(w))
    # s6 — runtime-assigned ND0: notification-envelope composition (undeclared class); the flow declares it an
    #      effect step, so its certificate carries the idempotency key commitment and attempt counter (H4) and
    #      is followed by completion evidence recording what the step reported — never that the customer
    #      received anything
    s6_key = idempotency_key(trace_id, "s6")
    w.step(None, None, "ND0", method_ref(methods_dir, "notification-envelope-1.0.0"),
           {"customer_ref": "cust-4471", "document_id": "doc-8c21"},
           {"envelope": {"to": "cust-4471", "document_id": "doc-8c21", "channel": "email"}},
           DET_ENV, REPLAY, flow=fl("s6"), trace_id=trace_id, effect=True, idempotency_key=s6_key, attempt=1)
    w.complete(None, None, "completed", {"delivered": True, "channel": "email"},
               external_ref={"message_id": "msg-" + secrets.token_hex(6)},
               flow=fl("s6"), trace_id=trace_id, idempotency_key=s6_key, attempt=1)
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def s5_claims(w: RunWriter, decision_commitment=None) -> list:
    """The s5 claims manifest of paper §4.4: a value claim on s4's `/decision`
    (field commitment from the disclosure store, unless one is forced for a
    negative) and a citation claim on s3's whole output."""
    s3 = next(c for c in w.certs if c["subject"]["step_id"] == "s3")
    return [
        {"kind": "value", "ref": {"step_id": "s4", "path": "/decision"},
         "commitment": decision_commitment or w.field_commitment("s4", "/decision")},
        {"kind": "citation", "ref": {"step_id": "s3"}, "commitment": s3["outputs"]["commitment"]},
    ]


def negative_claim(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Negative (H5): the s5 claims manifest carries a wrong commitment on
    its value claim (a `/decision` the chain never committed). The authority
    issues it — gate 2k copies claims verbatim and reference integrity is the
    verifier's — so this run is minted through the gate like any other; the
    verifier must report exactly `claim-commitment-mismatch` and nothing
    else. Its own disclosure directory carries the s4 field salt so the
    path-level claim is checked, not left unchecked."""
    w = RunWriter(auth, out)
    trace_id = secrets.token_hex(16)

    def nd0(step, name, inputs, outputs):
        w.step(None, None, "ND0", method_ref(methods_dir, name), inputs, outputs, DET_ENV, REPLAY,
               flow=fl(step), trace_id=trace_id)
    nd0("s1", "request-normalize-1.0.0", {"sku": " qt-1000 ", "quantity": "3"}, {"request": {"sku": "QT-1000", "quantity": 3}})
    nd0("s2", "session-policy-1.0.0", {"session_valid": True, "role": "customer"}, {"authorized": True})
    nd0("s3", "rate-card-price-1.0.0", {"quantity": 3, "unit_price": 149.99}, {"price": round(3 * 149.99, 2)})
    nd0("s4", "limits-check-3.1.0", {"limit": 250000, "exposure": 182500}, {"decision": "approve"})
    w.field_commitment("s4", "/decision")                         # the field IS disclosed; the claim lies about it
    wrong = salted_commitment("refer")[0]["commitment"]           # a commitment to a decision s4 never made
    w.step(None, None, "ND2", S5_METHOD,
           {"request": {"sku": "QT-1000", "quantity": 3}, "price": 449.97, "decision": "approve",
            "template": "quote-document.v1"},
           {"document_id": "doc-8c21", "summary": "Quote QT-1000 x3 at 449.97, referred for review; valid 30 days."},
           GEN_ENV, S5_ATTEST, flow=fl("s5"), trace_id=trace_id, claims=s5_claims(w, decision_commitment=wrong))
    s6_triple(w, trace_id, methods_dir)
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def s6_triple(w: RunWriter, trace_id: str, methods_dir: pathlib.Path):
    """s6 as the flow-bound run issues it: the effect step's certificate
    followed by a completed completion (H4)."""
    s6_key = idempotency_key(trace_id, "s6")
    w.step(None, None, "ND0", method_ref(methods_dir, "notification-envelope-1.0.0"),
           {"customer_ref": "cust-4471", "document_id": "doc-8c21"},
           {"envelope": {"to": "cust-4471", "document_id": "doc-8c21", "channel": "email"}},
           DET_ENV, REPLAY, flow=fl("s6"), trace_id=trace_id, effect=True, idempotency_key=s6_key, attempt=1)
    w.complete(None, None, "completed", {"delivered": True, "channel": "email"},
               external_ref={"message_id": "msg-" + secrets.token_hex(6)},
               flow=fl("s6"), trace_id=trace_id, idempotency_key=s6_key, attempt=1)


def idempotency_key(trace_id: str, step: str) -> str:
    """The salted commitment to the idempotency key under which the external
    system deduplicates the action (the key itself is never in a certificate)."""
    return salted_commitment(f"{FLOW_ID}:{trace_id}:{step}:notify")[0]["commitment"]


def reconciled_variant(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Variant (H4): s6's attempt 1 completes `unknown` (the send timed out —
    a timeout is not evidence that a write failed), the external system is
    queried by the same idempotency key and a `reconciled` completion
    records its answer (the message was sent), and attempt 2 never runs. The
    run closes `allow` / `completed`."""
    w = RunWriter(auth, out)
    trace_id = secrets.token_hex(16)
    common_steps(w, trace_id, methods_dir)
    s6_key = idempotency_key(trace_id, "s6")
    w.step(None, None, "ND0", method_ref(methods_dir, "notification-envelope-1.0.0"),
           {"customer_ref": "cust-4471", "document_id": "doc-8c21"},
           {"envelope": {"to": "cust-4471", "document_id": "doc-8c21", "channel": "email"}},
           DET_ENV, REPLAY, flow=fl("s6"), trace_id=trace_id, effect=True, idempotency_key=s6_key, attempt=1)
    w.complete(None, None, "unknown", {"error": "timeout", "elapsed_ms": 30000},
               flow=fl("s6"), trace_id=trace_id, idempotency_key=s6_key, attempt=1)
    w.complete(None, None, "reconciled", {"delivered": True, "channel": "email", "queried": "by idempotency key"},
               external_ref={"message_id": "msg-" + secrets.token_hex(6)},
               flow=fl("s6"), trace_id=trace_id, idempotency_key=s6_key, attempt=1)
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run, w


def common_steps(w: RunWriter, trace_id: str, methods_dir: pathlib.Path):
    """s1-s5 of the flow-bound run as the variants share them (s5 succeeds)."""
    def nd0(step, name, inputs, outputs):
        w.step(None, None, "ND0", method_ref(methods_dir, name), inputs, outputs, DET_ENV, REPLAY,
               flow=fl(step), trace_id=trace_id)
    nd0("s1", "request-normalize-1.0.0", {"sku": " qt-1000 ", "quantity": "3"}, {"request": {"sku": "QT-1000", "quantity": 3}})
    nd0("s2", "session-policy-1.0.0", {"session_valid": True, "role": "customer"}, {"authorized": True})
    nd0("s3", "rate-card-price-1.0.0", {"quantity": 3, "unit_price": 149.99}, {"price": round(3 * 149.99, 2)})
    nd0("s4", "limits-check-3.1.0", {"limit": 250000, "exposure": 182500}, {"decision": "approve"})
    w.step(None, None, "ND2", S5_METHOD,
           {"request": {"sku": "QT-1000", "quantity": 3}, "price": 449.97, "decision": "approve",
            "template": "quote-document.v1"},
           {"document_id": "doc-8c21", "summary": "Quote QT-1000 x3 at 449.97, approved within limits; valid 30 days."},
           GEN_ENV, S5_ATTEST, flow=fl("s5"), trace_id=trace_id)


def degraded_run(auth: Authority, out: pathlib.Path, methods_dir: pathlib.Path) -> tuple:
    """Variant (D11): s5 fails and the run takes its declared, latched on_fail
    edge to s6 — the customer is notified without the rendered document. The
    s5 attestation records the failed render (its committed output is the
    error the component reported); s6 is reached via on_fail and the manifest
    says so; outcome allow, termination completed. Convergent by declaration
    (binding B9): the path used only declared edges."""
    w = RunWriter(auth, out)
    trace_id = secrets.token_hex(16)

    def nd0(step, name, inputs, outputs):
        w.step(None, None, "ND0", method_ref(methods_dir, name), inputs, outputs, DET_ENV, REPLAY,
               flow=fl(step), trace_id=trace_id)

    nd0("s1", "request-normalize-1.0.0", {"sku": " qt-1000 ", "quantity": "3"}, {"request": {"sku": "QT-1000", "quantity": 3}})
    nd0("s2", "session-policy-1.0.0", {"session_valid": True, "role": "customer"}, {"authorized": True})
    nd0("s3", "rate-card-price-1.0.0", {"quantity": 3, "unit_price": 149.99}, {"price": round(3 * 149.99, 2)})
    nd0("s4", "limits-check-3.1.0", {"limit": 250000, "exposure": 182500}, {"decision": "approve"})
    w.step(None, None, "ND2", S5_METHOD,
           {"request": {"sku": "QT-1000", "quantity": 3}, "price": 449.97, "decision": "approve",
            "template": "quote-document.v1"},
           {"error": "render-timeout", "document_id": None},
           GEN_ENV, S5_ATTEST, flow=fl("s5"), trace_id=trace_id)
    nd0("s6", "notification-envelope-1.0.0", {"customer_ref": "cust-4471", "document_id": "none"},
        {"envelope": {"to": "cust-4471", "document_id": "none", "channel": "email"}})
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={"s6": "on_fail"})
    return trace_id, w.certs, run, w


def resign(cert: dict, provider) -> dict:
    """Sign a certificate AROUND the policy gate (negative examples only)."""
    unsigned = {k: v for k, v in cert.items() if k != "signature"}
    cert["signature"] = {"alg": "Ed25519", "value": base64.b64encode(provider.sign(jcs(unsigned))).decode()}
    return cert


class Forge:
    """Negative examples only: continue a run's chain by hand, signing
    around the policy gate on purpose, then hand the forged chain back to a
    fresh Authority so the remaining members and the run certificate are
    issued through the gate as usual. `providers` maps a chain-member kind
    (step | completion | authorization) to the key that signs it."""

    def __init__(self, base: RunWriter, out: pathlib.Path, providers: dict):
        self.base, self.out, self.providers = base, out, providers
        self.members = []                                   # (file name, member) of the forged chain
        out.mkdir(parents=True, exist_ok=True)
        shutil.copytree(base.disclose, out / "disclosure", dirs_exist_ok=True)

    def keep(self, upto: int):
        """Copy the base chain's first `upto` members byte-identical."""
        for name, member in self.base.members[:upto]:
            shutil.copyfile(self.base.out / name, self.out / name)
            self.members.append((name, member))

    def add(self, member: dict, name: str, kind: str = "step") -> dict:
        """Chain `member` after the kept members (position/prev recomputed),
        sign it with the kind's key around the gate, write it."""
        prev = cert_digest(self.members[-1][1]) if self.members else "genesis"
        member["chain"] = {"position": len(self.members) + 1, "prev": prev}
        resign(member, self.providers[kind])
        dump(self.out / name, member)
        self.members.append((name, member))
        return member

    def adopt(self, auth: Authority, run_id: str) -> RunWriter:
        """Give the forged chain to `auth` as that run's chain state (the one
        place the generator reaches into the authority) and return a writer
        that issues the rest through the gate."""
        members = [m for _, m in self.members]
        auth._chains[run_id] = (len(members) + 1, cert_digest(members[-1]), members)
        w = RunWriter(auth, self.out)
        w.certs = [m for m in members if "kind" not in m]
        w.members = list(self.members)
        return w


def negative_run(src: pathlib.Path, out: pathlib.Path, certs: list, run: dict, provider):
    """examples/flow-bound/negative/: the s4 certificate with subject.flow.step
    = "s3", re-signed; chain re-closed after it; s1-s3 copied byte-identical.
    Disclosure files are not copied: verify with
    --disclosure examples/flow-bound/disclosure to exercise replay as well."""
    out.mkdir(parents=True, exist_ok=True)
    for sid in ("s1", "s2", "s3"):
        shutil.copyfile(src / f"step-{sid}.dec.json", out / f"step-{sid}.dec.json")
    by_id = {c["subject"]["step_id"]: json.loads(json.dumps(c)) for c in certs}
    bad = by_id["s4"]
    bad["subject"]["flow"]["step"] = "s3"          # the lie: bound to s3 while step_id stays s4
    resign(bad, provider)
    dump(out / "step-s4.flow-step-s3.dec.json", bad)
    prev = cert_digest(bad)
    rechained = {"s4": bad}
    for sid in ("s5", "s6"):
        c = by_id[sid]
        c["chain"]["prev"] = prev
        resign(c, provider)
        dump(out / f"step-{sid}.dec.json", c)
        rechained[sid] = c
        prev = cert_digest(c)
    neg_run = json.loads(json.dumps(run))
    for entry in neg_run["manifest"]["steps"]:
        c = rechained.get(entry["step_id"])
        if c is not None:
            entry["cert_digest"] = cert_digest(c)
            entry["flow_step"] = c["subject"]["flow"]["step"]   # the authority copies it from the certificate
    neg_run["head"] = prev
    resign(neg_run, provider)
    dump(out / "run.dec.json", neg_run)


def negative_retry(auth: Authority, base: RunWriter, out: pathlib.Path, providers: dict, methods_dir: pathlib.Path):
    """Negative (H4): a retry after `unknown` with no reconciliation. The
    reconciled variant's chain is kept up to attempt 1's `unknown`
    completion; attempt 2's certificate is then signed around gate 2i (the
    authority would refuse it: retry-without-reconciliation), its completion
    and the run certificate are issued through the gate. The verifier must
    report exactly `retry-without-reconciliation` on the attempt-2
    certificate and nothing else."""
    f = Forge(base, out, providers)
    names = [n for n, _ in base.members]
    f.keep(names.index("completion-s6.dec.json") + 1)             # s1-s5, s6 attempt 1, completion unknown
    (f.out / "disclosure" / "s6.attempt-2-inputs.json").unlink(missing_ok=True)
    attempt1 = json.loads(json.dumps(f.members[-2][1]))
    assert attempt1["subject"]["step_id"] == "s6" and attempt1["subject"]["attempt_id"] == 1
    trace_id = attempt1["subject"]["run_id"]
    inputs = json.loads((base.disclose / "s6-inputs.json").read_text())["payload"]
    outputs = json.loads((base.disclose / "s6-outputs.json").read_text())["payload"]
    in_c, in_salt = salted_commitment(inputs)
    out_c, out_salt = salted_commitment(outputs)
    attempt2 = attempt1
    attempt2["subject"]["attempt_id"] = 2
    attempt2["inputs"], attempt2["outputs"] = in_c, out_c
    dump(f.out / "disclosure" / "s6.attempt-2-inputs.json", {"payload": inputs, "salt": in_salt})
    dump(f.out / "disclosure" / "s6.attempt-2-outputs.json", {"payload": outputs, "salt": out_salt})
    f.add(attempt2, "step-s6.attempt-2.dec.json", "step")        # around gate 2i
    w = f.adopt(auth, trace_id)
    key = attempt2["subject"]["idempotency_key_commitment"]
    w.complete(None, None, "completed", {"delivered": True, "channel": "email"},
               external_ref={"message_id": "msg-" + secrets.token_hex(6)},
               flow=fl("s6"), trace_id=trace_id, idempotency_key=key, attempt=2)
    run = w.close(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    return trace_id, w.certs, run


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate the signed example runs with one fresh ephemeral key.")
    ap.add_argument("--out", default=str(ROOT / "examples"), help="examples directory (default: examples/)")
    args = ap.parse_args(argv)
    out = pathlib.Path(args.out)
    methods_dir = out / "methods"
    flows_dir = out / "flow-bound" / "flows"
    if not (flows_dir / "quote-issue.flow.yaml").exists():
        raise SystemExit(f"flow registry missing: {flows_dir / 'quote-issue.flow.yaml'} (the canonical descriptor is an input)")

    registry = write_methods(methods_dir)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="dec-make-example-"))
    try:
        store = AuthorityStore(tmp / ".dec-authority")
        kid = store.init("operator.example")
        provider = store.provider()
        (out / "issuer-pubkey.pem").write_text(provider.public_pem())

        auth = Authority(store, registry, flow_registry=flows_dir)
        fb = out / "flow-bound"
        run_id = cargo_run(auth, out, methods_dir)
        hosted_id = hosted_run(auth, out / "hosted", methods_dir)
        trace_id, certs, run, _ = flow_bound_run(auth, fb, methods_dir)
        negative_run(fb, fb / "negative", certs, run, provider)
        providers = {"step": provider, "completion": provider}
        # each unit's variant and negative from its own generator function: any one can be dropped alone
        variants = [("D11 s5-degraded", fb / "variants" / "s5-degraded", degraded_run(auth, fb / "variants" / "s5-degraded", methods_dir))]
        rec = reconciled_variant(auth, fb / "variants" / "s6-reconciled", methods_dir)
        variants.append(("H4 s6-reconciled", fb / "variants" / "s6-reconciled", rec))
        negatives = [("H4 retry-without-reconciliation", fb / "negative" / "retry-without-reconciliation",
                      negative_retry(auth, rec[3], fb / "negative" / "retry-without-reconciliation", providers, methods_dir)),
                     ("H5 claim-commitment-mismatch", fb / "negative" / "claim-commitment-mismatch",
                      negative_claim(auth, fb / "negative" / "claim-commitment-mismatch", methods_dir))]
        downgrades = [e for e in store.log_entries() if e["event"] == "class_downgrade"]
        refusals = [e for e in store.log_entries() if e["event"] == "refused"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)   # the ephemeral key dies here

    print(f"key {kid} (ephemeral, discarded); public key -> {out / 'issuer-pubkey.pem'}")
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
