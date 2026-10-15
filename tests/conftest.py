"""Shared fixtures: repo paths, in-process access to the tools, an ephemeral
authority that mints runs into a temp directory, and a helper that runs the
verifier in-process (capturing its output) exactly as the CLI would."""
import base64
import json
import pathlib
import shutil
import sys

import pytest
import yaml

REPO = pathlib.Path(__file__).resolve().parent.parent
TOOLS = REPO / "tools"
EXAMPLES = REPO / "examples"
FLOW_BOUND = EXAMPLES / "flow-bound"
FLOWS = FLOW_BOUND / "flows"
NEGATIVE = FLOW_BOUND / "negative"
METHODS = EXAMPLES / "methods"
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
LEGACY = FIXTURES / "legacy-v0.1"
CANON = FIXTURES / "quote-issue.canon.yaml"

sys.path.insert(0, str(TOOLS))
import verify_dec as vd          # noqa: E402
import dec_authority as da       # noqa: E402

IMAGE = da.sha(b"example-image")
DET_ENV = {"image_digest": IMAGE, "runtime": "det-runtime/1.4"}
REPLAY = {"type": "replay_recipe", "detail": {"runtime_constraints": "det-runtime-profile-1", "replay": "bit"}}
GEN_ENV = {"image_digest": IMAGE, "runtime": "agent-runtime/2.1",
           "model": {"id": "example-lm", "version": "2026-06",
                     "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 1024}}}
ATTEST = {"type": "conformance_report",
          "detail": {"contract": "quote-document.v1", "suite_digest": da.sha(b"suite"),
                     "probes": {"runs": 5, "agreement": 0.96}, "freshness": "2026-10-01"}}
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
POLICY_VERSION = da.sha(b"policy-bundle-2026-10")


def method(name):
    base, version = name.rsplit("-", 1)
    return {"ref": f"methods/{base}", "version": version, "digest": da.sha((METHODS / f"{name}.json").read_bytes())}


def method_registry():
    return {da.sha(p.read_bytes()): {"profile": "det-runtime-profile-1", "ref": "methods/" + p.stem.rsplit("-", 1)[0]}
            for p in METHODS.glob("*.json")}


def dump(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True))


def run_verifier(capsys, *args):
    """Run verify_dec.main in-process; returns (rc, output)."""
    rc = vd.main([str(a) for a in args])
    out = capsys.readouterr().out
    return rc, out


def fl(step, version="2.1.0", flow_id="quote-issue"):
    return {"id": flow_id, "version": version, "step": step}


class Minter:
    """An ephemeral authority writing runs into tmp/<name>/ with disclosure
    files; also exposes a gate-bypassing signer for tampered chains."""

    def __init__(self, tmp: pathlib.Path, flows=FLOWS):
        self.tmp = tmp
        self.store = da.AuthorityStore(tmp / ".dec-authority")
        self.key_id = self.store.init("operator.example")
        self.policy_key_id = self.store.init_policy_authority("policy.operator.example")   # H1
        self.provider = self.store.provider()
        self.policy_provider = self.store.policy_provider()
        (tmp / "issuer-pubkey.pem").write_text(self.provider.public_pem())
        self.pubkey = tmp / "issuer-pubkey.pem"
        self.auth = da.Authority(self.store, method_registry(), flow_registry=flows)
        self.approver = da.MemoryKeyProvider("a-2026-10")                                   # H2: an approver's own key
        self.approver_id = "approver:a.example"
        self.store.register_approver(self.approver_id, self.approver.key_id, self.approver.public_pem())
        self.bundle = tmp / "trust-bundle.json"
        self.publish()

    def publish(self):
        """(Re)write the trust bundle beside the run directories (keys[],
        policy_authorities[], approvers[] as the store holds them)."""
        self.bundle.write_text(json.dumps(self.store.trust_bundle(), indent=2))
        return self.bundle

    def approve(self, d, inputs, *, provider=None, approver_id=None, not_before="2026-01-01T00:00:00Z",
                not_after="2099-01-01T00:00:00Z", subject=None, intended=None):
        """A human_approval attestation (H2) over `inputs`, written to
        d/approvals/<digest hex>.json; returns (approval, (commitment, salt))
        so the authorization and the step can reuse the commitment."""
        ic, isalt = intended or da.salted_commitment(inputs)
        doc = da.sign_approval(provider or self.approver, approver_id or self.approver_id, ic, not_before, not_after, subject)
        (d / "approvals").mkdir(exist_ok=True)
        dump(d / "approvals" / f"{da.cert_digest(doc).split(':', 1)[1]}.json", doc)
        return doc, (ic, isalt)

    def authorize(self, d, run_id, step_id, inputs, *, decision="allow", attempt=1, intended=None, **kw):
        """Authorization evidence through the authority (H1); returns the
        record and the (commitment, salt) the step must reuse as its inputs.
        File named authorization-<sid>[.attempt-n][.<decision>].dec.json."""
        ic, isalt = intended or da.salted_commitment(inputs)
        rec = self.auth.authorize_step(run_id, step_id, decision=decision, policy_version=POLICY_VERSION,
                                       intended_inputs=ic, attempt=attempt, **kw)
        sid = rec["subject"]["step_id"]
        stem = sid if attempt in (None, 1) else f"{sid}.attempt-{attempt}"
        path = d / f"authorization-{stem}.dec.json"
        if path.exists():
            path = d / f"authorization-{stem}.{decision}.{rec['chain']['position']}.dec.json"
        dump(path, rec)
        return rec, (ic, isalt)

    def run_dir(self, name):
        d = self.tmp / name
        (d / "disclosure").mkdir(parents=True, exist_ok=True)
        return d

    def runs_dir(self, name):
        """A directory for a parent/child pair: <name>/parent, <name>/child."""
        return self.run_dir(f"{name}/parent"), self.run_dir(f"{name}/child"), self.tmp / name

    def step(self, d, run_id, step_id, klass, m, inputs, outputs, env=DET_ENV, ev=REPLAY, intended=None, **kw):
        """`intended`: the (commitment, salt) an authorization committed to,
        reused as the step's inputs commitment."""
        ic, isalt = intended or da.salted_commitment(inputs)
        oc, osalt = da.salted_commitment(outputs)
        c = self.auth.issue_step(run_id, step_id, klass, m, ic, oc, env, ev, **kw)
        sid, attempt = c["subject"]["step_id"], c["subject"].get("attempt_id")
        stem = sid if attempt in (None, 1) else f"{sid}.attempt-{attempt}"   # the generator's convention
        if (d / f"step-{stem}.dec.json").exists():            # a repeated step: keep both certificates
            stem = f"{stem}.{c['chain']['position']}"
        dump(d / "disclosure" / f"{stem}-inputs.json", {"payload": inputs, "salt": isalt})
        dump(d / "disclosure" / f"{stem}-outputs.json", {"payload": outputs, "salt": osalt})
        dump(d / f"step-{stem}.dec.json", c)
        return c

    def complete(self, d, run_id, step_id, status, outputs, external_ref=None, **kw):
        """Completion evidence through the authority (H4); file named
        completion-<sid>[.attempt-n][.<status>].dec.json like the generator."""
        oc, _ = da.salted_commitment(outputs)
        ext = da.salted_commitment(external_ref)[0]["commitment"] if external_ref is not None else None
        m = self.auth.complete_step(run_id, step_id, status=status, outputs_commitment=oc, external_ref=ext, **kw)
        sid, attempt = m["subject"]["step_id"], m["subject"].get("attempt_id")
        stem = sid if attempt in (None, 1) else f"{sid}.attempt-{attempt}"
        path = d / f"completion-{stem}.dec.json"
        if path.exists():
            path = d / f"completion-{stem}.{status}.dec.json"
        dump(path, m)
        return m

    def close(self, d, run_id, agent="quote-agent/1.0.0", **closure):
        r = self.auth.issue_run(run_id, agent, **closure)
        dump(d / "run.dec.json", r)
        return r

    def resign(self, cert):
        unsigned = {k: v for k, v in cert.items() if k != "signature"}
        cert["signature"] = {"alg": "Ed25519", "value": base64.b64encode(self.provider.sign(da.jcs(unsigned))).decode()}
        return cert

    def quote_run(self, name, trace=TRACE, steps=("s1", "s2", "s3", "s4", "s5", "s6"), unbound=(),
                  flow_id="quote-issue", version="2.1.0", closure=None):
        """A quote-issue@2.1.0 run over the given declared steps (in that
        order), all ND0 except s5 (ND2); ids in `unbound` are issued without
        subject.flow. `closure`: keyword arguments for issue_run (outcome,
        termination, via, ...). Returns (dir, [certs], run)."""
        d = self.run_dir(name)
        certs = []
        declared = {}
        hit = (self.auth.flows or {}).get((flow_id, version)) if self.auth.flows else None
        if hit and len(hit) == 1:
            declared = {st.get("id"): st for st in (hit[0][1].get("spec") or {}).get("steps") or []}
        attempts = {}
        for sid in steps:
            kw = {"trace_id": trace}
            if sid not in unbound:
                kw["flow"] = fl(sid, version=version, flow_id=flow_id)
            if sid == "s5":
                certs.append(self.step(d, trace, "s5", "ND2",
                                       {"ref": "prompts/quote-document", "version": "1.0.0", "digest": da.sha(b"qd")},
                                       {"template": "quote-document.v1"}, {"document_id": "doc-1"}, GEN_ENV, ATTEST, **kw))
                continue
            name, inputs, outputs = ND0_STEPS.get(sid, ND0_STEPS["s3"])   # an undeclared step: any registered method
            if sid not in unbound and declared.get(sid, {}).get("effect") is True:
                # a declared effect step: authorization -> certificate -> completion (gates 2f, 2i); a repeated
                # occurrence is a new action under its own key (attempts are test_h4's business)
                attempts[sid] = attempts.get(sid, 0) + 1
                key = da.sha(f"key:{trace}:{sid}:{attempts[sid]}".encode())
                _, intended = self.authorize(d, trace, None, inputs, idempotency_key=key, **kw)
                certs.append(self.step(d, trace, sid, "ND0", method(name), inputs, outputs, intended=intended,
                                       effect=True, idempotency_key=key, attempt=1, **kw))
                self.complete(d, trace, None, "completed", {"delivered": True}, idempotency_key=key, attempt=1, **kw)
                continue
            certs.append(self.step(d, trace, sid, "ND0", method(name), inputs, outputs, **kw))
        run = self.close(d, trace, **(closure or {}))
        return d, certs, run


# replayable payloads per step of the flow-bound example (method, inputs, outputs)
ND0_STEPS = {
    "s1": ("request-normalize-1.0.0", {"sku": " qt-1000 ", "quantity": "3"}, {"request": {"sku": "QT-1000", "quantity": 3}}),
    "s2": ("session-policy-1.0.0", {"session_valid": True, "role": "customer"}, {"authorized": True}),
    "s3": ("rate-card-price-1.0.0", {"quantity": 3, "unit_price": 149.99}, {"price": 449.97}),
    "s4": ("limits-check-3.1.0", {"limit": 250000, "exposure": 182500}, {"decision": "approve"}),
    "s6": ("notification-envelope-1.0.0", {"customer_ref": "c-1", "document_id": "doc-1"},
           {"envelope": {"to": "c-1", "document_id": "doc-1", "channel": "email"}}),
}


@pytest.fixture
def minter(tmp_path):
    return Minter(tmp_path)


# A flow with the revision 2026-10-11 declarations (the shape of the running
# example's degradation edges: s3 on_fail -> review, s4 on_fail -> block, s5
# on_fail -> s6 latched, s6 an effect step with attempts), under its own id so
# the committed canonical descriptor is never retyped here.
DEGRADED_FLOW_YAML = """\
apiVersion: flow.spec/v0.2
kind: Flow
metadata:
  id: quote-degrade
  name: "Retail quote issuance with declared degradation (test flow)"
  version: 1.0.0
  owner: { business: retail-products, technical: team-quotes }
  criticality: P0
spec:
  trigger: { type: user_interaction }
  outcomes: [allow, block, clarify, review, error]
  steps:
    - { id: s1, component: edge.api-gateway,      op: receive,   kind: sync, next: [s2] }
    - { id: s2, component: identity.session,      op: authorize, kind: sync, next: [s3] }
    - { id: s3, component: payments.quote-engine, op: price,     kind: sync, on_fail: { outcome: review }, next: [s4] }
    - { id: s4, component: risk.limits-check,     op: evaluate,  kind: sync, nd_class: ND0,
        method: { ref: methods/limits-check, version: 3.1.0, digest: "sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6" },
        on_fail: { outcome: block }, next: [s5] }
    - { id: s5, component: docs.render,           op: generate,  kind: async, nd_class: ND2,
        on_fail: { to: s6, latch: true }, next: [s6] }
    - { id: s6, component: notify.customer,       op: deliver,   kind: async, effect: true,
        attempts: { max: 3, on_exceed: { outcome: error } } }
  cancel_propagation_s: 30
  max_decision_age_s: 300
  telemetry: { required_signals: [trace] }
"""


@pytest.fixture
def degraded_flow():
    return yaml.safe_load(DEGRADED_FLOW_YAML)


@pytest.fixture
def degraded_registry(tmp_path):
    """A flow registry directory holding DEGRADED_FLOW_YAML (quote-degrade@1.0.0)."""
    reg = tmp_path / "degraded-registry"
    reg.mkdir()
    (reg / "quote-degrade.flow.yaml").write_text(DEGRADED_FLOW_YAML)
    return reg


@pytest.fixture
def dminter(tmp_path, degraded_registry):
    """A Minter whose authority resolves the degraded test flow."""
    return Minter(tmp_path, flows=degraded_registry)


def dfl(step):
    return fl(step, version="1.0.0", flow_id="quote-degrade")


@pytest.fixture
def canon_flow():
    return yaml.safe_load(CANON.read_text())


@pytest.fixture
def example_copy(tmp_path):
    """A disposable copy of examples/ so tests can tamper with files."""
    shutil.copytree(EXAMPLES, tmp_path / "examples")
    return tmp_path / "examples"
