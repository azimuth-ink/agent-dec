"""Issuing authority v0.2 (spec/02 gate 2b-2e, run closure, trust bundle,
issuance log): refusals carry their reason; downgrades are logged; the v0.1
call shape still works."""
import json

import pytest

from conftest import (FLOWS, TRACE, DET_ENV, REPLAY, GEN_ENV, ATTEST, ND0_STEPS, da, fl, method, method_registry)


def commit(x):
    return da.salted_commitment(x)[0]


def issue(auth, run_id, step_id, klass, m, env=DET_ENV, ev=REPLAY, **kw):
    return auth.issue_step(run_id, step_id, klass, m, commit({"a": 1}), commit({"b": 2}), env, ev, **kw)


@pytest.fixture
def store(tmp_path):
    s = da.AuthorityStore(tmp_path / ".dec-authority")
    s.init("operator.example")
    return s


@pytest.fixture
def auth(store):
    return da.Authority(store, method_registry(), flow_registry=FLOWS)


def refusal(fn, reason):
    with pytest.raises(da.PolicyError) as ei:
        fn()
    assert ei.value.reason == reason, str(ei.value)
    return ei.value


def test_v01_call_shape_still_issues_unbound(auth):
    c = issue(auth, "r-1", "s4", "ND0", method("limits-check-3.1.0"))
    assert c["dec_version"] == "0.2" and set(c["subject"]) == {"run_id", "step_id", "class"}


def test_level_rules_unchanged(auth):
    refusal(lambda: issue(auth, "r", "s1", "ND0", {"ref": "methods/x", "version": "0.0.1", "digest": da.sha(b"x")}),
            "nd0-unregistered")
    refusal(lambda: issue(auth, "r", "s1", "ND2", {"ref": "prompts/p", "version": "1.0.0", "digest": da.sha(b"p")},
                          {"image_digest": da.sha(b"i"), "runtime": "agent-runtime/2.1"}, ATTEST), "model-missing")


def test_gate_2b_flow_not_found(store):
    auth = da.Authority(store, method_registry(), flow_registry=FLOWS)
    m = method("limits-check-3.1.0")
    refusal(lambda: issue(auth, None, None, "ND0", m, flow=fl("s4", "9.9.9"), trace_id=TRACE), "flow-not-found")
    refusal(lambda: issue(auth, None, None, "ND0", m, flow=fl("s9"), trace_id=TRACE), "flow-not-found")
    refusal(lambda: issue(auth, None, None, "ND0", m, flow=fl("s4", flow_id="no-such-flow"), trace_id=TRACE), "flow-not-found")
    e = refusal(lambda: issue(auth, None, "s3", "ND0", m, flow=fl("s4"), trace_id=TRACE), "flow-not-found")
    assert "caller step_id 's3' != subject.flow.step 's4'" in e.detail
    refusal(lambda: issue(auth, None, None, "ND0", m, flow={"id": "quote-issue", "version": "2.0.0"}, trace_id=TRACE),
            "flow-not-found")
    # no registry configured: every bound request is refused so the runtime can re-issue unbound
    none = da.Authority(store, method_registry())
    e = refusal(lambda: issue(none, None, None, "ND0", m, flow=fl("s4"), trace_id=TRACE), "flow-not-found")
    assert "no flow registry configured" in e.detail
    # ...and the refusals are in the issuance log
    assert [r["reason"] for r in store.log_entries() if r["event"] == "refused"] == ["flow-not-found"] * 6


def test_gate_2c_method_digest(auth):
    refusal(lambda: issue(auth, None, None, "ND0", method("rate-card-price-1.0.0"), flow=fl("s4"), trace_id=TRACE),
            "method-digest")
    # an ND2 request bound to s4 with the wrong digest is refused too (B5 is universal where a digest is declared)
    refusal(lambda: issue(auth, None, None, "ND2", method("rate-card-price-1.0.0"), GEN_ENV, ATTEST, flow=fl("s4"), trace_id=TRACE),
            "method-digest")
    c = issue(auth, None, None, "ND0", method("limits-check-3.1.0"), flow=fl("s4"), trace_id=TRACE)
    assert c["subject"] == {"run_id": TRACE, "step_id": "s4", "class": "ND0", "trace_id": TRACE,
                            "flow": {"id": "quote-issue", "version": "2.0.0", "step": "s4"}}


def test_gate_2c_declared_replayable_class_without_digest(store, tmp_path):
    reg = tmp_path / "reg"; reg.mkdir()
    text = (FLOWS / "quote-issue.flow.yaml").read_text().replace(
        "      method: { ref: methods/limits-check, version: 3.1.0, digest: \"sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6\" }\n", "")
    (reg / "quote-issue.flow.yaml").write_text(text)
    auth = da.Authority(store, method_registry(), flow_registry=reg)
    e = refusal(lambda: issue(auth, None, None, "ND0", method("limits-check-3.1.0"), flow=fl("s4"), trace_id=TRACE),
                "method-digest")
    assert "DG10" in e.detail


def test_gate_2d_class_rule(auth, store):
    # s5 declared ND2: ND0 and ND1 are more deterministic -> class-upgrade
    refusal(lambda: issue(auth, None, None, "ND0", method("rate-card-price-1.0.0"), flow=fl("s5"), trace_id=TRACE), "class-upgrade")
    refusal(lambda: issue(auth, None, None, "ND1", method("rate-card-price-1.0.0"), GEN_ENV,
                          {"type": "selection_record", "detail": {}}, flow=fl("s5"), trace_id=TRACE), "class-upgrade")
    # s4 declared ND0: ND2 is less deterministic -> accepted with a class_downgrade note
    c = issue(auth, None, None, "ND2", method("limits-check-3.1.0"), GEN_ENV, ATTEST, flow=fl("s4"), trace_id=TRACE,
              reason="det-runtime unavailable")
    assert c["subject"]["class"] == "ND2"
    notes = [r for r in store.log_entries() if r["event"] == "class_downgrade"]
    assert len(notes) == 1
    assert {k: notes[0][k] for k in ("run_id", "step_id", "declared", "issued", "reason")} == \
        {"run_id": TRACE, "step_id": "s4", "declared": "ND0", "issued": "ND2", "reason": "det-runtime unavailable"}
    # same class as declared: no note
    issue(auth, None, None, "ND2", {"ref": "prompts/quote-document", "version": "1.0.0", "digest": da.sha(b"q")},
          GEN_ENV, ATTEST, flow=fl("s5"), trace_id=TRACE)
    assert len([r for r in store.log_entries() if r["event"] == "class_downgrade"]) == 1
    # undeclared class (s3): any class, no note
    issue(auth, None, None, "ND3", method("rate-card-price-1.0.0"), GEN_ENV, ATTEST, flow=fl("s3"), trace_id=TRACE)
    assert len([r for r in store.log_entries() if r["event"] == "class_downgrade"]) == 1


def test_gate_2e_trace_binding(auth):
    c = issue(auth, None, None, "ND0", method("limits-check-3.1.0"), flow=fl("s4"), trace_id=TRACE)
    assert c["subject"]["run_id"] == TRACE == c["subject"]["trace_id"]
    c = issue(auth, "r-explicit", None, "ND0", method("limits-check-3.1.0"), flow=fl("s4"), trace_id=TRACE)
    assert c["subject"]["run_id"] == "r-explicit" and c["subject"]["trace_id"] == TRACE
    c = issue(auth, "r-plain", "s4", "ND0", method("limits-check-3.1.0"), trace_id=TRACE)
    assert c["subject"] == {"run_id": "r-plain", "step_id": "s4", "class": "ND0", "trace_id": TRACE}
    refusal(lambda: issue(auth, None, "s4", "ND0", method("limits-check-3.1.0")), "schema")


def test_issuance_log_records_the_declaration_in_force(auth, store):
    issue(auth, None, None, "ND0", method("limits-check-3.1.0"), flow=fl("s4"), trace_id=TRACE)
    rec = [r for r in store.log_entries() if r["event"] == "issued"][-1]
    assert rec["flow"] == {"id": "quote-issue", "version": "2.0.0", "step": "s4"}
    assert rec["declaration"]["path"].endswith("quote-issue.flow.yaml")
    assert rec["declaration"]["sha256"] == da.sha((FLOWS / "quote-issue.flow.yaml").read_bytes())


def test_run_closure_copies_bindings_and_refuses_disagreement(auth):
    for sid in ("s1", "s2", "s3", "s4"):
        name, i, o = ND0_STEPS[sid]
        issue(auth, None, None, "ND0", method(name), flow=fl(sid), trace_id=TRACE)
    issue(auth, TRACE, "extra", "ND0", method("rate-card-price-1.0.0"), trace_id=TRACE)      # unbound, same run
    run = auth.issue_run(TRACE, "quote-agent/1.0.0")
    assert run["subject"] == {"run_id": TRACE, "trace_id": TRACE, "flow": {"id": "quote-issue", "version": "2.0.0"}}
    assert [m.get("flow_step") for m in run["manifest"]["steps"]] == ["s1", "s2", "s3", "s4", None]
    assert "flow_step" not in run["manifest"]["steps"][4]
    # disagreement on trace_id across the run -> refuse closure
    issue(auth, "r-mixed", "s1", "ND0", method("request-normalize-1.0.0"), trace_id=TRACE)
    issue(auth, "r-mixed", "s2", "ND0", method("session-policy-1.0.0"), trace_id="0" * 32)
    refusal(lambda: auth.issue_run("r-mixed", "a/1"), "run-binding")


def test_run_closure_refuses_two_flow_versions(store, tmp_path):
    reg = tmp_path / "reg"; reg.mkdir()
    src = (FLOWS / "quote-issue.flow.yaml").read_text()
    (reg / "a.flow.yaml").write_text(src)
    (reg / "b.flow.yaml").write_text(src.replace("version: 2.0.0", "version: 2.1.0"))
    auth = da.Authority(store, method_registry(), flow_registry=reg)
    issue(auth, "r", None, "ND0", method("limits-check-3.1.0"), flow=fl("s4", "2.0.0"), trace_id=TRACE)
    issue(auth, "r", None, "ND0", method("limits-check-3.1.0"), flow=fl("s4", "2.1.0"), trace_id=TRACE)
    refusal(lambda: auth.issue_run("r", "a/1"), "run-binding")


def test_ambiguous_declaration_is_flow_not_found(store, tmp_path):
    reg = tmp_path / "reg"; reg.mkdir()
    src = (FLOWS / "quote-issue.flow.yaml").read_text()
    (reg / "a.flow.yaml").write_text(src)
    (reg / "b.flow.yaml").write_text(src)
    auth = da.Authority(store, method_registry(), flow_registry=reg)
    e = refusal(lambda: issue(auth, None, None, "ND0", method("limits-check-3.1.0"), flow=fl("s4"), trace_id=TRACE), "flow-not-found")
    assert "ambiguous" in e.detail


def test_trust_bundle_v02(store):
    b = store.trust_bundle()
    assert b["format"] == "dec-trust/0.2" and "flow_registries" not in b
    store.register_flow_registry("flows.operator.example", "flows/")
    b = store.trust_bundle()
    assert b["flow_registries"] == [{"id": "flows.operator.example", "ref": "flows/"}]
    store.register_flow_registry("flows.operator.example", "https://flows.example/registry", public_key_pem="PEM")
    b = store.trust_bundle()
    assert b["flow_registries"] == [{"id": "flows.operator.example", "ref": "https://flows.example/registry", "public_key_pem": "PEM"}]
    assert {k["status"] for k in b["keys"]} == {"active"}


def test_cli_register_flows_and_status(tmp_path, capsys):
    d = tmp_path / "auth"
    assert da.main(["init", "--dir", str(d), "--issuer-id", "op.example"]) == 0
    assert da.main(["register-flows", "--dir", str(d), "--id", "flows.op.example", "--ref", "flows/"]) == 0
    assert da.main(["status", "--dir", str(d)]) == 0
    out = capsys.readouterr().out
    assert "flow registry flows.op.example -> flows/" in out
    assert da.main(["trust-bundle", "--dir", str(d), "--out", str(tmp_path / "tb.json")]) == 0
    assert json.loads((tmp_path / "tb.json").read_text())["format"] == "dec-trust/0.2"
