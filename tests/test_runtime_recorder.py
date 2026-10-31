"""The runtime adapter's Recorder (S4 unit R1; ADR-0001, ADR-0004, ADR-0005):
step boundaries of any runtime, every member through the authority's gate,
the generator's file layout, so the existing verifier reads the run
unchanged; the policy callable records a decision and never makes one; a
refusal is surfaced, never swallowed; the one runtime rule — a denied
effect step's callable is not executed."""
import json

import pytest

from conftest import DET_ENV, FLOWS, GEN_ENV, METHODS, ATTEST, POLICY_VERSION, run_verifier, da, method, vd
import runtime as rt

S5_METHOD = {"ref": "prompts/quote-document", "version": "1.0.0", "digest": da.sha(b"prompt-template-quote-document-1.0.0")}
FLOW = {"id": "quote-issue", "version": "2.1.0"}


def limits_check(i):
    return {"decision": "approve" if i["exposure"] <= i["limit"] else "refer"}


def envelope(i):
    return {"envelope": {"to": i["customer_ref"], "document_id": i["document_id"], "channel": "email"}}


def allow(req):
    return {"decision": "allow", "policy_version": POLICY_VERSION, "reason": f"allow {req.step_id} attempt {req.attempt}"}


def deny(req):
    return {"decision": "deny", "policy_version": POLICY_VERSION, "reason": "policy-unavailable"}


@pytest.fixture
def auth(tmp_path):
    """An ephemeral authority whose method map comes from examples/methods
    (calc.v0 artifacts under the det-runtime profile, the configuration
    record under `hosted`) and whose flow registry is the canonical one."""
    store = da.AuthorityStore(tmp_path / ".dec-authority")
    store.init("operator.example")
    store.init_policy_authority("policy.operator.example")
    return da.Authority(store, rt.method_map(METHODS), flow_registry=FLOWS)


@pytest.fixture
def out(tmp_path):
    return tmp_path / "run"


# --- a three-step run verifies clean with the existing verifier ---------------------------------------

def test_three_step_run_verifies_clean(auth, out, capsys):
    rec = rt.Recorder(auth, out, environment=DET_ENV)
    margin, _ = rec.step("s1", lambda i: {"margin": i["payload_limit"] - i["current_load"]},
                         {"payload_limit": 18600.0, "current_load": 14288.0}, klass="ND0", method=method("cargo-load-margin-2.3.1"))
    rec.step("s2", lambda i: {"explanation": "4312 kg of additional cargo"}, {"margin": margin["margin"]}, klass="ND2",
             method={"ref": "prompts/load-limit-explainer", "version": "1.2.0", "digest": da.sha(b"p")},
             environment=GEN_ENV, evidence_detail=ATTEST["detail"])
    rec.step("s3", lambda i: {"pounds": round(i["kilograms"] * 2.20462, 1)}, {"kilograms": margin["margin"]},
             klass="ND0", method=method("kg-to-lb-1.0.0"))
    run = rec.close(outcome=None, termination="completed")
    assert run["manifest"]["termination"] == "completed" and "terminated_at" in run["manifest"]
    assert sorted(p.name for p in out.glob("*.json")) == ["run.dec.json", "step-s1.dec.json", "step-s2.dec.json",
                                                           "step-s3.dec.json", "trust-bundle.json"]
    assert sorted(p.name for p in (out / "disclosure").iterdir()) == [f"{s}-{k}.json" for s in ("s1", "s2", "s3") for k in ("inputs", "outputs")]
    rc, o = run_verifier(capsys, "--dir", out)
    assert rc == 0, o
    assert "verified-replayed  s1" in o and "verified-attested  s2" in o and "verified-replayed  s3" in o
    assert "RUN VERDICT: verified" in o
    # the default evidence of an ND0 step names the method's registered profile; ND2 is a conformance report
    assert rec.certs[0]["evidence"] == {"type": "replay_recipe", "detail": {"runtime_constraints": "det-runtime-profile-1", "replay": "bit"}}
    assert rec.certs[1]["evidence"]["type"] == "conformance_report" and rec.certs[1]["evidence"]["detail"]["contract"] == ATTEST["detail"]["contract"]


def test_trace_id_is_run_id_by_default_and_binding_is_optional(auth, out):
    rec = rt.Recorder(auth, out, environment=DET_ENV)
    assert rec.run_id == rec.trace_id and len(rec.trace_id) == 32
    _, c = rec.step("s1", lambda i: {"pounds": round(i["kilograms"] * 2.20462, 1)}, {"kilograms": 1.0}, klass="ND0",
                    method=method("kg-to-lb-1.0.0"))
    assert c["subject"]["trace_id"] == rec.run_id == c["subject"]["run_id"] and "flow" not in c["subject"]
    bound = rt.Recorder(auth, out.parent / "bound", flow=FLOW, trace_id="4bf92f3577b34da6a3ce929d0e0e4736", environment=DET_ENV)
    _, c = bound.step("s4", limits_check, {"limit": 1, "exposure": 0}, klass="ND0")      # method from the declaration
    assert c["subject"]["flow"] == {"id": "quote-issue", "version": "2.1.0", "step": "s4"}
    assert c["subject"]["run_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert c["method"]["digest"] == "sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6"


# --- the effect-step triple through the policy callable ----------------------------------------------

def test_effect_allow_is_the_triple_and_verifies(auth, out, capsys):
    rec = rt.Recorder(auth, out, flow=FLOW, environment=DET_ENV)
    inputs = {"customer_ref": "cust-4471", "document_id": "doc-8c21"}
    res = rec.effect("s6", lambda i: rt.StepResult(envelope(i), external_ref={"message_id": "msg-1"}), inputs,
                     policy=allow, idempotency_key="quote-issue:s6:notify", klass="ND0",
                     method=method("notification-envelope-1.0.0"))
    assert res.status == "completed" and len(res.attempts) == 1
    a = res.attempts[0]
    assert a.authorization["kind"] == "authorization" and a.authorization["decision"]["reason"] == "allow s6 attempt 1"
    assert a.certificate["subject"]["idempotency_key_commitment"] == res.idempotency_key_commitment
    assert a.certificate["subject"]["attempt_id"] == 1
    assert a.completion["status"] == "completed" and "external_ref_commitment" in a.completion
    # the intended inputs the decision committed to are the certificate's inputs commitment (B10)
    assert a.authorization["intended_inputs"] == a.certificate["inputs"]
    assert [n for n, _ in rec.members] == ["authorization-s6.dec.json", "step-s6.dec.json", "completion-s6.dec.json"]
    rec.close(outcome="allow", termination="completed", via={})
    rc, o = run_verifier(capsys, "--dir", out, "--flow-registry", FLOWS)
    assert rc == 0, o
    assert "(a) authorization checked on 1 effect step(s)" in o and "(d) completion/attempts checked on 1 effect step(s)" in o
    assert "FINDING" not in o


def test_denied_effect_step_is_recorded_and_its_callable_never_runs(auth, out, capsys):
    rec = rt.Recorder(auth, out, flow=FLOW, environment=DET_ENV)
    ran = []

    def send(i):
        ran.append(i)
        return envelope(i)
    inputs = {"customer_ref": "cust-4471", "document_id": "doc-8c21"}
    rec.step("s4", limits_check, {"limit": 1, "exposure": 0}, klass="ND0")
    res = rec.effect("s6", send, inputs, policy=deny, idempotency_key="k", klass="ND0", method=method("notification-envelope-1.0.0"))
    assert res.status == "denied" and ran == []                     # the one runtime rule (ADR-0005)
    assert res.attempts[0].decision == "deny" and res.attempts[0].authorization["decision"]["reason"] == "policy-unavailable"
    assert [n for n, _ in rec.members] == ["step-s4.dec.json", "authorization-s6.dec.json"]
    # forcing the step through step() after the deny is refused by the adapter before execution ...
    with pytest.raises(rt.AdapterError, match="no allow decision"):
        rec.step("s6", send, inputs, klass="ND0", method=method("notification-envelope-1.0.0"), idempotency_key="k")
    assert ran == []
    # ... and the authority's gate refuses the certificate too (effect-without-authorization), surfaced and recorded
    rec._decisions[("s6", 1)] = {"decision": {"decision": "allow"}}         # lie to the adapter; the gate still knows
    with pytest.raises(da.PolicyError) as e:
        rec.step("s6", send, inputs, klass="ND0", method=method("notification-envelope-1.0.0"), idempotency_key="k")
    assert e.value.reason == "effect-without-authorization" and rec.refusals[-1][:2] == ("s6", "effect-without-authorization")
    assert ran == [inputs]                                            # step() executes, then the gate withholds the certificate
    # the run still closes (a deny is evidence) and verifies: no certificate followed the deny
    rec.close(outcome="error", termination="failed")
    rc, o = run_verifier(capsys, "--dir", out, "--flow-registry", FLOWS)
    assert rc == 0, o
    assert "authorization      s6  decision=deny" in o and "FINDING" not in o


def test_failed_and_unknown_attempts_retry_and_reconcile(auth, out, capsys):
    rec = rt.Recorder(auth, out, flow=FLOW, environment=DET_ENV)
    inputs = {"customer_ref": "cust-4471", "document_id": "doc-8c21"}
    calls = []

    def flaky(i):
        calls.append(1)
        if len(calls) == 1:          # the envelope was composed (committed, replayable); the send was rejected (the report)
            raise rt.StepFailed("smtp-rejected", outputs=envelope(i), report={"delivered": False, "error": "smtp-rejected"})
        return envelope(i)
    res = rec.effect("s6", flaky, inputs, policy=allow, idempotency_key="k", attempts_max=3, klass="ND0",
                     method=method("notification-envelope-1.0.0"))
    assert [a.status for a in res.attempts] == ["failed", "completed"] and res.status == "completed"
    assert res.attempts[1].certificate["subject"]["attempt_id"] == 2
    names = [n for n, _ in rec.members]
    assert names == ["authorization-s6.dec.json", "step-s6.dec.json", "completion-s6.dec.json",
                     "authorization-s6.attempt-2.dec.json", "step-s6.attempt-2.dec.json", "completion-s6.attempt-2.dec.json"]
    rec.close(outcome="allow", termination="completed", via={})
    rc, o = run_verifier(capsys, "--dir", out, "--flow-registry", FLOWS)
    assert rc == 0, o
    assert "realized: s6×2" in o and "status=failed  attempt=1" in o and "FINDING" not in o

    # unknown -> reconcile answers completed -> a reconciled completion; no retry
    rec2 = rt.Recorder(auth, out.parent / "unknown", flow=FLOW, environment=DET_ENV)
    asked = []

    def timeout(i):
        raise rt.Timeout("timeout", outputs=envelope(i), report={"error": "timeout", "elapsed_ms": 30000})

    def reconcile(key):
        asked.append(key)
        return "completed", {"delivered": True, "queried": "by idempotency key"}, {"message_id": "msg-9"}
    res = rec2.effect("s6", timeout, inputs, policy=allow, idempotency_key="k2", attempts_max=3, reconcile=reconcile,
                      klass="ND0", method=method("notification-envelope-1.0.0"))
    assert asked == ["k2"] and res.status == "completed" and len(res.attempts) == 1
    a = res.attempts[0]
    assert a.completion["status"] == "unknown" and a.reconciled["status"] == "reconciled" and "external_ref_commitment" in a.reconciled
    assert [n for n, _ in rec2.members][-2:] == ["completion-s6.dec.json", "completion-s6.reconciled.dec.json"]
    rec2.close(outcome="allow", termination="completed", via={})
    rc, o = run_verifier(capsys, "--dir", out.parent / "unknown", "--flow-registry", FLOWS)
    assert rc == 0 and "status=reconciled" in o, o

    # unknown with no reconciliation answer: no retry is attempted (B17), the unknown stands
    rec3 = rt.Recorder(auth, out.parent / "unknown-stays", flow=FLOW, environment=DET_ENV)
    res = rec3.effect("s6", timeout, inputs, policy=allow, idempotency_key="k3", attempts_max=3, reconcile=lambda k: "unknown",
                      klass="ND0", method=method("notification-envelope-1.0.0"))
    assert res.status == "unknown" and len(res.attempts) == 1 and res.attempts[0].reconciled is None


def test_step_failed_is_certified_then_reraised(auth, out):
    rec = rt.Recorder(auth, out, flow=FLOW, environment=DET_ENV)

    def render(i):
        raise rt.StepFailed("render-timeout", outputs={"error": "render-timeout", "document_id": "none"})
    with pytest.raises(rt.StepFailed) as e:
        rec.step("s5", render, {"template": "quote-document.v1"}, klass="ND2", method=S5_METHOD, environment=GEN_ENV,
                 evidence_detail=ATTEST["detail"])
    assert e.value.cert is rec.certs[-1]
    disclosed = json.loads((out / "disclosure" / "s5-outputs.json").read_text())["payload"]
    assert disclosed == {"error": "render-timeout", "document_id": "none"}


# --- claims: passthrough, and commitments taken from the chain ------------------------------------------

def test_claims_manifest_passthrough_and_computed(auth, out, capsys):
    rec = rt.Recorder(auth, out, flow=FLOW, environment=DET_ENV)
    rec.step("s3", lambda i: {"price": round(i["quantity"] * i["unit_price"], 2)}, {"quantity": 3, "unit_price": 149.99},
             klass="ND0", method=method("rate-card-price-1.0.0"))
    rec.step("s4", limits_check, {"limit": 250000, "exposure": 182500}, klass="ND0")
    verbatim = {"kind": "citation", "ref": {"step_id": "s3"}, "commitment": rec.certificate("s3")["outputs"]["commitment"]}
    _, c = rec.step("s5", lambda i: {"document_id": "doc-1", "summary": "ok"}, {"template": "quote-document.v1"},
                    klass="ND2", method=S5_METHOD, environment=GEN_ENV, evidence_detail=ATTEST["detail"],
                    claims=[{"kind": "value", "ref": {"step_id": "s4", "path": "/decision"}}, verbatim])
    assert c["claims"][1] == verbatim                                    # passthrough: untouched
    computed = c["claims"][0]
    salt = json.loads((out / "disclosure" / "s4-outputs.json").read_text())["fields"]["/decision"]
    assert computed["commitment"] == vd.field_commitment({"decision": "approve"}, "/decision", salt)
    rec.close(outcome="allow", termination="completed")
    rc, o = run_verifier(capsys, "--dir", out, "--flow-registry", FLOWS)
    assert rc == 0, o
    assert "claims (step 1c): 2 claim(s) on 1 certificate(s): 2 checked, 0 UNCHECKED" in o
    # an empty manifest is the claims-complete declaration and passes through as such
    rec2 = rt.Recorder(auth, out.parent / "empty", environment=DET_ENV)
    _, c = rec2.step("s1", lambda i: {"pounds": 2.2}, {"kilograms": 1}, klass="ND0", method=method("kg-to-lb-1.0.0"), claims=[])
    assert c["claims"] == []
    with pytest.raises(rt.AdapterError, match="no certificate for that step"):
        rec2.step("s2", lambda i: {"pounds": 2.2}, {"kilograms": 1}, klass="ND0", method=method("kg-to-lb-1.0.0"),
                  claims=[{"kind": "citation", "ref": {"step_id": "s9"}}])


# --- the adapter never claims more than the gate allows (ADR-0005) ----------------------------------------

def test_nd0_for_an_unregistered_method_is_refused_and_surfaced(auth, out):
    rec = rt.Recorder(auth, out, environment=DET_ENV)
    with pytest.raises(da.PolicyError) as e:
        rec.step("s1", lambda i: {"x": 1}, {"a": 1}, klass="ND0",
                 method={"ref": "methods/unreviewed", "version": "0.0.1", "digest": da.sha(b"unreviewed")})
    assert e.value.reason == "nd0-unregistered"
    assert rec.refusals == [("s1", "nd0-unregistered", e.value.detail)] and rec.certs == []
    assert not list(out.glob("*.dec.json"))                     # nothing written for a refused step


def test_hosted_nd1_carries_a_configuration_record(auth, out, capsys):
    rec = rt.Recorder(auth, out, environment=DET_ENV)
    record = {**method("dispute-classifier-1.2.0"), "kind": "hosted"}
    env = {**GEN_ENV, "model": {"id": "dispute-reasons", "version": "2026-09", "params": {"temperature": 0}}}
    _, c = rec.step("s1", lambda i: {"reason": "quantity-error"}, {"dispute_text": "three, ordered two"}, klass="ND1",
                    method=record, environment=env)
    assert c["evidence"] == {"type": "configuration_record", "detail": {"replay": "none", "record_digest": record["digest"]}}
    rec.close(outcome=None, termination="completed")
    rc, o = run_verifier(capsys, "--dir", out)
    assert rc == 0 and "kind=hosted (configuration record digest validated; no replay)" in o, o
    with pytest.raises(da.PolicyError) as e:                      # ND0 hosted: the gate refuses, the adapter does not soften it
        rec.step("s2", lambda i: {"reason": "other"}, {"dispute_text": "x"}, klass="ND0", method=record)
    assert e.value.reason == "hosted-method"


def test_non_json_payloads_are_an_adapter_error_not_a_str(auth, out):
    rec = rt.Recorder(auth, out, environment=DET_ENV)

    class Opaque:
        pass
    with pytest.raises(rt.AdapterError, match=r"s1 inputs/blob: Opaque is not JSON"):
        rec.step("s1", lambda i: {"pounds": 1.0}, {"kilograms": 1, "blob": Opaque()}, klass="ND0", method=method("kg-to-lb-1.0.0"))
    with pytest.raises(rt.AdapterError, match=r"s1 outputs/pounds: non-finite float"):
        rec.step("s1", lambda i: {"pounds": float("nan")}, {"kilograms": 1}, klass="ND0", method=method("kg-to-lb-1.0.0"))
    with pytest.raises(rt.AdapterError, match=r"inputs/1: key 2 is not a string|inputs/: key 2"):
        rec.step("s1", lambda i: {"pounds": 1.0}, {2: 1}, klass="ND0", method=method("kg-to-lb-1.0.0"))
    assert rec.certs == [] and not list(out.glob("*.dec.json"))
    with pytest.raises(rt.AdapterError, match="no method given"):
        rec.step("s1", lambda i: {"pounds": 1.0}, {"kilograms": 1}, klass="ND0")
    with pytest.raises(rt.AdapterError, match="no environment given"):
        rt.Recorder(auth, out.parent / "noenv").step("s1", lambda i: {"pounds": 1.0}, {"kilograms": 1}, klass="ND0",
                                                       method=method("kg-to-lb-1.0.0"))


def test_task_grant_rides_on_every_member_and_close_records_completion_none(auth, out, capsys):
    grant = da.sha(b"grant")
    rec = rt.Recorder(auth, out, flow=FLOW, task_grant=grant, environment=DET_ENV, clock=lambda: "2026-10-31T00:00:00Z")
    rec.step("s4", limits_check, {"limit": 1, "exposure": 0}, klass="ND0")
    inputs = {"customer_ref": "c", "document_id": "d"}
    rec.authorize("s6", inputs, allow, attempt=1, idempotency_key="k")
    rec.step("s6", envelope, inputs, klass="ND0", method=method("notification-envelope-1.0.0"), idempotency_key="k")
    with pytest.raises(da.PolicyError) as e:                      # closed over a missing completion: refused, surfaced
        rec.close(outcome="allow", termination="completed")
    assert e.value.reason == "completion-missing" and rec.refusals[-1][0] == "run"
    run = rec.close(outcome="allow", termination="completed", completion_none={"s6": "host crashed before reporting"})
    assert run["manifest"]["terminated_at"] == "2026-10-31T00:00:00Z"
    assert run["manifest"]["steps"][1]["completion"] == {"status": "none", "reason": "host crashed before reporting"}
    assert all(m["subject"]["task_grant_commitment"] == grant for _, m in rec.members)
    rc, o = run_verifier(capsys, "--dir", out, "--flow-registry", FLOWS)
    assert rc == 0 and "(c) grant agreement (B13) checked on 3 member(s)" in o, o


def test_method_map_profiles():
    m = rt.method_map(METHODS)
    profiles = {v["ref"]: v["profile"] for v in m.values()}
    assert profiles["methods/limits-check"] == "det-runtime-profile-1" and profiles["methods/dispute-classifier"] == "hosted"
    assert "sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6" in m


def test_generator_imports_the_shared_helpers_back():
    import make_example as me
    assert me.dump is rt.dump and me.step_stem is rt.step_stem and me.unique is rt.unique and me.disclose_field is rt.disclose_field
    assert rt.step_stem("s6", 1) == "s6" and rt.step_stem("s6", 2) == "s6.attempt-2"
