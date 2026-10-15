"""D13 — hosted set-bounded methods (spec/01 "Hosted set-bounded methods";
spec/02 gate 2j; paper §3): `method.kind: artifact | hosted` (default
artifact), evidence type `configuration_record` with `replay: none`, the
verifier never attempts replay for a hosted method and validates the
configuration record's digest when the record is disclosed, the authority
accepts ND1 hosted only for a configuration record entered beside the
registered methods and refuses ND0 hosted outright."""
import copy
import json
import sys

import pytest
from jsonschema import Draft202012Validator

from conftest import REPO, TOOLS, TRACE, da, dump, method, run_verifier, vd, GEN_ENV, DET_ENV, REPLAY, ND0_STEPS

sys.path.insert(0, str(TOOLS))
import make_example as me   # noqa: E402

SCHEMA = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
V = Draft202012Validator(SCHEMA)
RECORD = me.CONFIGURATION_RECORDS["dispute-classifier-1.2.0"]
RECORD_DIGEST = "sha256:" + me.DISPUTE_CLASSIFIER_SHA256
HOSTED = {"ref": "methods/dispute-classifier", "version": "1.2.0", "digest": RECORD_DIGEST, "kind": "hosted"}
CONF_EVIDENCE = {"type": "configuration_record", "detail": {"replay": "none", "record_digest": RECORD_DIGEST}}
MODEL_ENV = {"image_digest": da.sha(b"example-image"), "runtime": "agent-runtime/2.1",
             "model": {"id": "dispute-reasons", "version": "2026-09", "params": {"temperature": 0}}}


def errors(doc):
    return sorted(f"{e.json_path}: {e.message}" for e in V.iter_errors(doc))


@pytest.fixture
def hosted_registry():
    return {**{da.sha(p.read_bytes()): {"profile": "det-runtime-profile-1", "ref": "methods/" + p.stem.rsplit("-", 1)[0]}
               for p in (REPO / "examples" / "methods").glob("*.json")},
            RECORD_DIGEST: {"profile": "hosted", "ref": "methods/dispute-classifier"}}


@pytest.fixture
def hminter(minter, hosted_registry):
    minter.auth = da.Authority(minter.store, hosted_registry, flow_registry=None)
    return minter


def test_configuration_record_is_the_companion_flow_digest():
    data = da.jcs(RECORD)
    assert da.sha(data) == RECORD_DIGEST
    assert data == (b'{"model":"dispute-reasons","provider":"example-vendor","template_digest":'
                    b'"sha256:7a1c0a0b4e3d5f6a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2","version":"2026-09"}')


def test_schema_method_kind_and_configuration_record(hminter):
    d = hminter.run_dir("h")
    c = hminter.step(d, "r-h", "s1", "ND1", HOSTED, {"dispute_text": "x"}, {"reason": "other"}, MODEL_ENV, CONF_EVIDENCE)
    assert errors(c) == [] and c["method"]["kind"] == "hosted"
    m = SCHEMA["$defs"]["stepCertificate"]["properties"]["method"]["properties"]["kind"]
    assert m["enum"] == ["artifact", "hosted"] and m["default"] == "artifact"
    assert "configuration_record" in SCHEMA["$defs"]["stepCertificate"]["properties"]["evidence"]["properties"]["type"]["enum"]
    bad = copy.deepcopy(c); bad["method"]["kind"] = "remote"
    assert errors(bad) != []
    bad = copy.deepcopy(c); bad["evidence"]["detail"]["replay"] = "bit"      # configuration_record requires replay none
    assert errors(bad) != []
    bad = copy.deepcopy(c); del bad["evidence"]["detail"]["replay"]
    assert errors(bad) != []
    bad = copy.deepcopy(c); bad["subject"]["class"] = "ND0"                   # hosted is never ND0
    assert errors(bad) != []
    for k in ("ND2", "ND3"):
        ok = copy.deepcopy(c); ok["subject"]["class"] = k
        assert errors(ok) == []
    ok = copy.deepcopy(c); ok["method"]["kind"] = "artifact"; ok["subject"]["class"] = "ND0"
    ok["evidence"] = REPLAY
    assert errors(ok) == []
    # a v0.1 certificate carries neither method.kind nor configuration_record evidence
    v01 = copy.deepcopy(c); v01["dec_version"] = "0.1"
    assert errors(v01) != []
    v01["method"].pop("kind"); v01["evidence"] = {"type": "selection_record", "detail": {}}
    assert errors(v01) == []


def test_verifier_never_replays_a_hosted_method(hminter, capsys, monkeypatch, tmp_path):
    d = hminter.run_dir("h")
    hminter.step(d, "r-h", "s1", "ND1", HOSTED, {"dispute_text": "x"}, {"reason": "other"}, MODEL_ENV, CONF_EVIDENCE)
    hminter.close(d, "r-h")
    calls = []
    monkeypatch.setattr(vd, "execute_method", lambda *a, **k: calls.append(a) or {})
    methods = tmp_path / "methods"; methods.mkdir()
    (methods / "dispute-classifier-1.2.0.json").write_bytes(da.jcs(RECORD))
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", hminter.pubkey, "--methods", methods)
    assert rc == 0 and calls == []
    assert "verified-attested  s1  class=ND1  method=methods/dispute-classifier@1.2.0  kind=hosted (configuration record digest validated; no replay)" in out
    # record not disclosed: still attested, says so
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", hminter.pubkey, "--methods", tmp_path / "none")
    assert rc == 0 and "kind=hosted (configuration record not disclosed; no replay)" in out and calls == []
    # disclosed record is not the certified configuration
    (methods / "dispute-classifier-1.2.0.json").write_bytes(da.jcs({**RECORD, "version": "2026-10"}))
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", hminter.pubkey, "--methods", methods)
    assert rc == 1 and "disclosed-mismatch     step-s1.dec.json: configuration record digest mismatch" in out
    assert calls == []


def test_verifier_requires_configuration_record_evidence_for_hosted_nd1(hminter, capsys):
    d = hminter.run_dir("h")
    c = hminter.step(d, "r-h", "s1", "ND1", HOSTED, {"a": 1}, {"reason": "other"}, MODEL_ENV, CONF_EVIDENCE)
    hminter.close(d, "r-h")
    c["evidence"] = {"type": "selection_record", "detail": {"candidate_set_digest": da.sha(b"c"), "selection_commitment": da.sha(b"s")}}
    hminter.resign(c); dump(d / "step-s1.dec.json", c)
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", hminter.pubkey)
    assert rc == 1 and "structural-invalid     step-s1.dec.json: ND1 with method.kind hosted requires evidence.type configuration_record, not selection_record" in out


def test_gate_2j(hminter, minter):
    auth = hminter.auth
    ic, oc = da.salted_commitment({"a": 1})[0], da.salted_commitment({"reason": "other"})[0]
    with pytest.raises(da.PolicyError) as ei:                           # ND0 hosted: refused outright
        auth.issue_step("r", "s1", "ND0", HOSTED, ic, oc, DET_ENV, REPLAY)
    assert ei.value.reason == "hosted-method" and "not replayable" in ei.value.detail
    with pytest.raises(da.PolicyError) as ei:                           # ND1 hosted with a replay claim
        auth.issue_step("r", "s1", "ND1", HOSTED, ic, oc, MODEL_ENV, {"type": "configuration_record", "detail": {"replay": "bit"}})
    assert ei.value.reason == "hosted-method"
    with pytest.raises(da.PolicyError) as ei:
        auth.issue_step("r", "s1", "ND1", HOSTED, ic, oc, MODEL_ENV, {"type": "selection_record", "detail": {}})
    assert ei.value.reason == "hosted-method"
    with pytest.raises(da.PolicyError) as ei:                           # a record not entered beside the methods
        auth.issue_step("r", "s1", "ND1", {**HOSTED, "digest": da.sha(b"unreviewed-record")}, ic, oc, MODEL_ENV, CONF_EVIDENCE)
    assert ei.value.reason == "hosted-method" and "profile hosted" in ei.value.detail
    c = auth.issue_step("r", "s1", "ND1", HOSTED, ic, oc, MODEL_ENV, CONF_EVIDENCE)
    assert c["subject"]["class"] == "ND1" and c["method"]["kind"] == "hosted"
    # ND2 hosted generation: unconstrained by 2j (the class promises nothing about replay)
    c = auth.issue_step("r", "s2", "ND2", {**HOSTED, "digest": da.sha(b"any-record")}, ic, oc, GEN_ENV,
                        {"type": "conformance_report", "detail": {"contract": "x"}})
    assert c["method"]["kind"] == "hosted"
    # a plain authority (no hosted entry in its map) refuses the ND1 hosted claim
    from conftest import method_registry
    plain = da.Authority(minter.store, method_registry(), flow_registry=None)
    with pytest.raises(da.PolicyError) as ei:
        plain.issue_step("r", "s1", "ND1", HOSTED, ic, oc, MODEL_ENV, CONF_EVIDENCE)
    assert ei.value.reason == "hosted-method"
    # an artifact ND0 step is unaffected
    name, i, o = ND0_STEPS["s4"]
    c = plain.issue_step("r", "s4", "ND0", method(name), ic, oc, DET_ENV, REPLAY)
    assert "kind" not in c["method"]


def test_fb4_digest_equality_holds_for_a_hosted_declared_step(hminter, capsys, tmp_path):
    reg = tmp_path / "reg"; reg.mkdir()
    (reg / "dispute.flow.yaml").write_text(f"""
apiVersion: flow.spec/v0.2
kind: Flow
metadata: {{ id: quote-dispute, name: d, version: 1.0.0, owner: {{ business: b, technical: t }}, criticality: P0 }}
spec:
  trigger: {{ type: user_interaction }}
  steps:
    - {{ id: s3, component: payments.quote-engine, op: classify, kind: sync, nd_class: ND1,
        method: {{ ref: methods/dispute-classifier, version: 1.2.0, digest: "{RECORD_DIGEST}", kind: hosted }} }}
  telemetry: {{ required_signals: [trace] }}
""")
    hminter.auth = da.Authority(hminter.store, hminter.auth.registry, flow_registry=reg)
    d = hminter.run_dir("h")
    hminter.step(d, None, None, "ND1", HOSTED, {"a": 1}, {"reason": "other"}, MODEL_ENV, CONF_EVIDENCE,
                 flow={"id": "quote-dispute", "version": "1.0.0", "step": "s3"}, trace_id=TRACE)
    hminter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", hminter.pubkey, "--flow-registry", reg)
    assert rc == 0 and "registry half FB4 passed" in out and "reading:  convergent" in out
    with pytest.raises(da.PolicyError) as ei:                           # B5 on the configuration-record digest
        hminter.auth.issue_step(None, None, "ND1", {**HOSTED, "digest": da.sha(b"other")}, da.salted_commitment({})[0],
                                da.salted_commitment({})[0], MODEL_ENV, CONF_EVIDENCE,
                                flow={"id": "quote-dispute", "version": "1.0.0", "step": "s3"}, trace_id=TRACE)
    assert ei.value.reason == "method-digest"
