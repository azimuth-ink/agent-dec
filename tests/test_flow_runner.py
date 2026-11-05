"""FlowRunner (S4 unit R2; ADR-0002): quote-issue@2.1.0 executed over Python
stand-ins through the Recorder — s4 the real limits-check calc (registered,
replayed), s5 an ND2 attestation carrying the claims manifest, s6 an effect
step through a stub policy — verifies clean and convergent with the
existing verifier; the degraded variant takes the latched on_fail edge; a
cancelled run; a two-step loop fixture exercising every on_exceed form;
the runner's own refusals (latched re-entry, undeclared edge, repeat off a
loop), a denied effect step and attempts exhaustion."""
import copy

import pytest
import yaml

from conftest import (ATTEST, DET_ENV, FLOWS, GEN_ENV, METHODS, POLICY_VERSION, CANON, run_verifier, da, method)
import runtime as rt
from flow_runner import FlowRunner, StepImpl, StepResult

S5_METHOD = {"ref": "prompts/quote-document", "version": "1.0.0", "digest": da.sha(b"prompt-template-quote-document-1.0.0")}
TRIGGER = {"sku": " qt-1000 ", "quantity": 3, "session_valid": True, "role": "customer", "unit_price": 149.99,
           "limit": 250000, "exposure": 182500, "template": "quote-document.v1", "customer_ref": "cust-4471"}


def allow(req):
    return {"decision": "allow", "policy_version": POLICY_VERSION, "reason": f"allow {req.step_id}"}


def deny(req):
    return {"decision": "deny", "policy_version": POLICY_VERSION, "reason": "policy-unavailable"}


def nd0(name, fn, **kw):
    return StepImpl(fn, "ND0", method=method(name), **kw)


def quote_steps(*, s5=None, s6=None, policy=allow):
    """Stand-ins for s1-s6: the ND0 ones compute exactly what the verifier's
    calc.v0 procedures compute (so they replay); s5 is an ND2 stub."""
    return {
        "s1": nd0("request-normalize-1.0.0", lambda i: {"request": {"sku": i["sku"].strip().upper(), "quantity": int(i["quantity"])}}),
        "s2": nd0("session-policy-1.0.0", lambda i: {"authorized": bool(i["session_valid"]) and i["role"] in ("customer", "agent")}),
        "s3": nd0("rate-card-price-1.0.0", lambda i: {"price": round(i["quantity"] * i["unit_price"], 2)}),
        "s4": StepImpl(lambda i: {"decision": "approve" if i["exposure"] <= i["limit"] else "refer"}, "ND0"),   # method: declared
        "s5": StepImpl(s5 or (lambda i: {"document_id": "doc-8c21", "summary": f"Quote {i['request']['sku']} x{i['request']['quantity']} at {i['price']}, {i['decision']}d within limits."}),
                       "ND2", method=S5_METHOD, environment=GEN_ENV, evidence_detail=ATTEST["detail"],
                       claims=[{"kind": "value", "ref": {"step_id": "s4", "path": "/decision"}}, {"kind": "citation", "ref": {"step_id": "s3"}}]),
        "s6": nd0("notification-envelope-1.0.0", s6 or (lambda i: StepResult(
            {"envelope": {"to": i["customer_ref"], "document_id": i["document_id"], "channel": "email"}},
            external_ref={"message_id": "msg-8c21"})), policy=policy),
    }


@pytest.fixture
def auth(tmp_path):
    store = da.AuthorityStore(tmp_path / ".dec-authority")
    store.init("operator.example")
    store.init_policy_authority("policy.operator.example")
    return da.Authority(store, rt.method_map(METHODS), flow_registry=FLOWS)


@pytest.fixture
def factory(auth, tmp_path):
    def make(**kw):
        return rt.Recorder(auth, tmp_path / "run", environment=DET_ENV, task_grant=da.sha(b"grant"), **kw)
    return make


def verify(capsys, d, *extra):
    return run_verifier(capsys, "--dir", d, "--flow-registry", FLOWS, "--methods", METHODS, *extra)


# --- quote-issue@2.1.0 end to end ---------------------------------------------------------------------

def test_quote_issue_run_verifies_convergent(factory, tmp_path, capsys):
    runner = FlowRunner(CANON, quote_steps(), factory, default_outcome="allow")
    r = runner.run(TRIGGER)
    assert (r.outcome, r.termination, r.path) == ("allow", "completed", ["s1", "s2", "s3", "s4", "s5", "s6"])
    assert r.via == {s: "primary" for s in r.path} and r.notes == []
    assert [c["subject"]["class"] for c in r.certificates] == ["ND0", "ND0", "ND0", "ND0", "ND2", "ND0"]
    assert [m["via"] for m in r.run["manifest"]["steps"]] == ["primary"] * 6
    assert r.run["manifest"]["outcome"] == "allow" and r.run["manifest"]["termination"] == "completed"
    names = [n for n, _ in r.recorder.members]
    assert names[-3:] == ["authorization-s6.dec.json", "step-s6.dec.json", "completion-s6.dec.json"]
    rc, o = verify(capsys, tmp_path / "run", "--require-convergent")
    assert rc == 0, o
    assert "verified-replayed  s4  class=ND0  method=methods/limits-check@3.1.0  flow=quote-issue@2.1.0/s4" in o
    assert "verified-attested  s5" in o and "verified-replayed  s6" in o
    assert "claims (step 1c): 2 claim(s) on 1 certificate(s): 2 checked, 0 UNCHECKED" in o
    assert "(a) authorization checked on 1 effect step(s); freshness (B16) checked against max_decision_age_s 300" in o
    assert "(c) grant agreement (B13) checked on 7 member(s)" in o
    assert "realized: s1 s2 s3 s4 s5 s6" in o and "reading:  convergent" in o and "FINDING" not in o


def test_degraded_s5_takes_the_latched_edge_to_s6(factory, tmp_path, capsys):
    def render(i):
        raise rt.StepFailed("render-timeout", outputs={"error": "render-timeout", "document_id": "none"})
    r = FlowRunner(CANON, quote_steps(s5=render), factory, default_outcome="allow").run(TRIGGER)
    assert (r.outcome, r.termination, r.path) == ("allow", "completed", ["s1", "s2", "s3", "s4", "s5", "s6"])
    assert r.via["s6"] == "on_fail" and r.via["s5"] == "primary"
    assert r.notes == ["s5: failed (render-timeout)", "s5 -> s6 (on_fail, latched)"]
    assert r.run["manifest"]["steps"][5]["via"] == "on_fail"
    # the failed render's report is the attested output, and the notification went out without the document
    assert r.certificates[4]["subject"]["class"] == "ND2"
    assert r.recorder.certificate("s6")["subject"]["step_id"] == "s6"
    rc, o = verify(capsys, tmp_path / "run", "--require-convergent")
    assert rc == 0, o
    assert "realized: s1 s2 s3 s4 s5 ->s6" in o and "degraded: s5 -> s6 (on_fail, latched)" in o and "reading:  convergent" in o


def test_cancelled_run_records_termination(factory, tmp_path, capsys):
    def cancel(i):
        raise rt.Cancelled("operator stop")
    r = FlowRunner(CANON, quote_steps(s5=cancel), factory, default_outcome="allow").run(TRIGGER)
    assert (r.outcome, r.termination, r.path) == (None, "cancelled", ["s1", "s2", "s3", "s4"])
    assert r.notes == ["cancelled at s5 (operator stop)"]
    assert "terminated_at" in r.run["manifest"] and "outcome" not in r.run["manifest"]
    assert len(r.certificates) == 4 and r.via == {s: "primary" for s in ("s1", "s2", "s3", "s4")}
    rc, o = verify(capsys, tmp_path / "run", "--require-convergent")
    assert rc == 0, o
    assert "termination: cancelled" in o and "steps not run are not absent" in o and "reading:  convergent" in o


def test_denied_effect_step_fails_the_run_without_executing(factory, tmp_path, capsys):
    ran = []

    def send(i):
        ran.append(1)
        return {"envelope": {}}
    r = FlowRunner(CANON, quote_steps(s6=send, policy=deny), factory, default_outcome="allow").run(TRIGGER)
    assert ran == [] and (r.outcome, r.termination) == ("error", "failed")
    assert r.path == ["s1", "s2", "s3", "s4", "s5", "s6"] and "s6" not in r.via      # no certificate for s6
    assert r.notes == ["s6: denied (policy-unavailable); the callable was not executed",
                       "s6: failed with no on_fail declared; the run fails"]
    assert [n for n, _ in r.recorder.members][-1] == "authorization-s6.dec.json"
    rc, o = verify(capsys, tmp_path / "run")
    assert rc == 0 and "decision=deny" in o and "FINDING" not in o, o


def test_attempts_exhausted_takes_attempts_on_exceed(factory, tmp_path, capsys):
    def never(i):
        raise rt.StepFailed("smtp-rejected", outputs={"envelope": {"to": i["customer_ref"], "document_id": i["document_id"], "channel": "email"}},
                            report={"delivered": False, "error": "smtp-rejected"})
    r = FlowRunner(CANON, quote_steps(s6=never), factory, default_outcome="allow").run(TRIGGER)
    assert (r.outcome, r.termination) == ("error", "completed")               # s6: attempts {max: 3, on_exceed: {outcome: error}}
    assert r.via["s6"] == "primary" and len(r.certificates) == 8
    assert [c["subject"]["attempt_id"] for c in r.certificates[5:]] == [1, 2, 3]
    assert r.notes == ["attempts-exceeded: s6 failed 3 attempt(s) = attempts.max", "s6 -> outcome error (attempts.on_exceed)"]
    rc, o = verify(capsys, tmp_path / "run", "--require-convergent")
    assert rc == 0, o
    assert "realized: s1 s2 s3 s4 s5 s6×3" in o and "reading:  convergent" in o and "FINDING" not in o
    # the exit is read at the bound (erratum 2026-11-05), not by s6 happening to be the last declared step
    assert "degraded: s6 -> outcome error (attempts.on_exceed after 3 attempts)" in o


def test_denied_first_step_closes_with_an_empty_manifest(factory, tmp_path, capsys):
    """Erratum 2026-11-05: a run whose only member is the deny of its first
    effect step still closes — the manifest is empty, the run certificate is
    bound to the flow the deny names, and the reading is absent."""
    steps = quote_steps()
    steps["s1"] = StepImpl(steps["s1"].fn, "ND0", method=steps["s1"].method, policy=deny)
    r = FlowRunner(CANON, steps, factory, default_outcome="allow").run(TRIGGER)
    assert r.path == ["s1"] and r.certificates == [] and (r.outcome, r.termination) == ("error", "failed")
    assert r.run["manifest"]["steps"] == [] and r.run["subject"]["flow"] == {"id": "quote-issue", "version": "2.1.0"}
    assert [n for n, _ in r.recorder.members] == ["authorization-s1.dec.json"]
    rc, o = verify(capsys, tmp_path / "run")
    assert rc == 0 and "0 steps, chain intact" in o and "decision=deny" in o and "FINDING" not in o and "NOTE" not in o, o
    assert "realized: (empty)" in o and "reading:  absent(declared-not-run: s1 s2 s3 s4 s5 s6)" in o


def test_allow_not_followed_by_a_certificate_is_noted(factory, tmp_path, capsys):
    """Erratum 2026-11-05: an allow with no certificate after it (the step
    was cancelled after its authorization) is the informational note
    authorization-unconsumed — not a finding; the evidence verdict stands."""
    def stop(i):
        raise rt.Cancelled("operator stop")
    r = FlowRunner(CANON, quote_steps(s6=stop), factory, default_outcome="allow").run(TRIGGER)
    assert (r.outcome, r.termination, r.path) == (None, "cancelled", ["s1", "s2", "s3", "s4", "s5"])
    assert [n for n, _ in r.recorder.members][-2:] == ["step-s5.dec.json", "authorization-s6.dec.json"]
    rc, o = verify(capsys, tmp_path / "run", "--require-convergent")
    assert rc == 0 and "FINDING" not in o, o
    assert "NOTE      authorization-unconsumed authorization-s6.dec.json: allow for s6 attempt 1 is not followed by a step certificate" in o
    assert "(a) 1 authorization(s) not followed by a certificate (noted)" in o and "reading:  convergent" in o


def test_nd0_failure_without_the_methods_output_is_refused(factory, tmp_path):
    """Erratum 2026-11-05: a failure report is not a replayable output. An
    ND0 step that fails must commit to the method's own output
    (StepFailed(outputs=...)); without it the adapter refuses to issue a
    replay claim that would verify disclosed-mismatch."""
    def crash(i):
        raise rt.StepFailed("limits service unreachable")                    # no outputs: nothing replayable to commit to
    steps = quote_steps()
    steps["s4"] = StepImpl(crash, "ND0")                                     # method: the declared step's
    with pytest.raises(rt.AdapterError, match="ND0 step failed without an output to commit to"):
        FlowRunner(CANON, steps, factory, default_outcome="allow").run(TRIGGER)


def test_unknown_completion_is_not_retried(factory, tmp_path, capsys):
    def hang(i):                                                             # the envelope was computed; the send timed out
        raise rt.Timeout("timeout", outputs={"envelope": {"to": i["customer_ref"], "document_id": i["document_id"], "channel": "email"}})
    r = FlowRunner(CANON, quote_steps(s6=hang), factory, default_outcome="allow").run(TRIGGER)
    assert len(r.certificates) == 6 and r.recorder.members[-1][1]["status"] == "unknown"
    assert (r.outcome, r.termination) == ("error", "failed")
    assert r.notes == ["s6: completion unknown", "s6: failed with no on_fail declared; the run fails"]
    rc, o = verify(capsys, tmp_path / "run")                                 # the ND0 step still replays: it committed to its output
    assert rc == 0 and "verified-replayed  s6" in o and "status=unknown" in o, o


def test_timeout_without_the_methods_output_is_refused_on_an_nd0_step(factory, tmp_path):
    def hang(i):
        raise rt.Timeout("timeout")                                          # nothing replayable to commit to
    with pytest.raises(rt.AdapterError, match="ND0 step failed without an output to commit to"):
        FlowRunner(CANON, quote_steps(s6=hang), factory, default_outcome="allow").run(TRIGGER)


# --- the runner's own refusals ------------------------------------------------------------------------

def test_undeclared_edge_and_latched_reentry_are_refused(factory, tmp_path, capsys):
    flow = yaml.safe_load(CANON.read_text())
    flow["spec"]["steps"][3]["next"] = ["s5", "s6"]           # s4 may branch (a test-only declaration)
    steps = quote_steps()
    steps["s4"] = StepImpl(lambda i: StepResult({"decision": "approve"}, to="s2"), "ND0")
    r = FlowRunner(flow, steps, factory, default_outcome="allow").run(TRIGGER)
    assert (r.outcome, r.termination, r.path) == ("error", "failed", ["s1", "s2", "s3", "s4"])
    assert r.notes == ["refused: s4 -> s2 is not a declared edge (next: ['s5', 's6'])"]
    rc, o = verify(capsys, tmp_path / "run")
    assert rc == 0 and "termination: failed" in o, o

    # a latched edge taken (s5 -> s6), then s6 names s5 again: the re-entry is refused, the run closes failed
    flow2 = yaml.safe_load(CANON.read_text())
    flow2["spec"]["steps"][5]["next"] = ["s5"]                # s6 may go back to s5 (test-only; makes s5/s6 a cycle without a loop step)
    steps2 = quote_steps(s5=lambda i: (_ for _ in ()).throw(rt.StepFailed("render-timeout", outputs={"document_id": "none"})),
                         s6=lambda i: StepResult({"envelope": {"to": i["customer_ref"], "document_id": i["document_id"], "channel": "email"}}, to="s5"))
    runner = FlowRunner(flow2, steps2, factory, default_outcome="allow")
    r = runner.run(TRIGGER)
    assert r.path == ["s1", "s2", "s3", "s4", "s5", "s6"] and (r.outcome, r.termination) == ("error", "failed")
    assert r.notes[-1] == "refused: repeat — s5 ran already and is not on a declared loop step's cycle"
    # the latch rule itself (the verifier's: off every declared path from the target): every step reached by declared
    # edges after the target lies within its reach, so along declared edges the latch holds by construction; the rule
    # refuses a step that is not
    assert runner._refusal("s4", {"s4": 1}, [("s5", "s6")]).startswith(
        "refused: latched re-entry — s4 is off every declared path from s6 after the latched edge s5 -> s6")
    assert runner._refusal("s6", {}, [("s5", "s6")]) is None


def test_multi_successor_step_needs_a_branch_and_closes_failed_on_a_defect(factory, tmp_path):
    flow = yaml.safe_load(CANON.read_text())
    flow["spec"]["steps"][3]["next"] = ["s5", "s6"]
    with pytest.raises(rt.AdapterError, match="must return StepResult"):
        FlowRunner(flow, quote_steps(), factory, default_outcome="allow").run(TRIGGER)
    assert (tmp_path / "run" / "run.dec.json").exists()         # closed termination failed before surfacing the defect
    with pytest.raises(rt.AdapterError, match="no implementation for declared step s6"):
        steps = quote_steps()
        del steps["s6"]
        FlowRunner(CANON, steps, factory, default_outcome="allow").run(TRIGGER)
    with pytest.raises(rt.AdapterError, match="needs a policy callable"):
        steps = quote_steps()
        steps["s6"] = nd0("notification-envelope-1.0.0", lambda i: {})
        FlowRunner(CANON, steps, factory, default_outcome="allow").run(TRIGGER)


# --- loops: bound.on_exceed in every form on a two-step loop ------------------------------------------

LOOP_YAML = """\
apiVersion: flow.spec/v0.2
kind: Flow
metadata: { id: reprice-loop, name: "two-step bounded loop (test flow)", version: 1.0.0,
            owner: { business: retail-products, technical: team-quotes }, criticality: P2 }
spec:
  trigger: { type: event }
  outcomes: [allow, review, error]
  steps:
    - { id: s1, component: payments.quote-engine, op: reprice,  kind: sync, nd_class: ND2, next: [s2] }
    - { id: s2, component: risk.limits-check,     op: evaluate, kind: loop, nd_class: ND0,
        method: { ref: methods/limits-check, version: 3.1.0, digest: "sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6" },
        bound: { max: 2, on_exceed: flag }, next: [s1, s3] }
    - { id: s3, component: notify.customer,       op: deliver,  kind: sync }
  telemetry: { required_signals: [trace] }
"""


def loop_flow(on_exceed):
    doc = yaml.safe_load(LOOP_YAML)
    doc["spec"]["steps"][1]["bound"]["on_exceed"] = on_exceed
    return doc


def loop_steps():
    return {
        "s1": StepImpl(lambda i: {"exposure": i["exposure"] - 50000}, "ND2",
                       method={"ref": "prompts/reprice", "version": "1.0.0", "digest": da.sha(b"reprice")}, environment=GEN_ENV,
                       evidence_detail=ATTEST["detail"]),
        "s2": StepImpl(lambda i: StepResult({"decision": "approve" if i["exposure"] <= i["limit"] else "refer"},
                                            to="s3" if i["exposure"] <= i["limit"] else "s1"), "ND0"),
        "s3": nd0("kg-to-lb-1.0.0", lambda i: {"pounds": round(i["kilograms"] * 2.20462, 1)}),
    }


def run_loop(on_exceed, tmp_path, exposure, doc=None):
    """Write the loop flow into its own registry, build an authority over it,
    run the flow with the stand-ins; the run lands in tmp_path/loop-run."""
    doc = doc or loop_flow(on_exceed)
    reg = tmp_path / "loop-registry"
    reg.mkdir(exist_ok=True)
    (reg / "reprice-loop.flow.yaml").write_text(yaml.safe_dump(doc))
    store = da.AuthorityStore(tmp_path / ".dec-authority-loop")
    store.init("operator.example")
    store.init_policy_authority("policy.operator.example")
    auth = da.Authority(store, rt.method_map(METHODS), flow_registry=reg)
    runner = FlowRunner(doc, loop_steps(), lambda **kw: rt.Recorder(auth, tmp_path / "loop-run", environment=DET_ENV, **kw),
                        default_outcome="allow")
    return runner.run({"exposure": exposure, "limit": 250000, "kilograms": 1.0}), reg


def test_loop_within_bound(tmp_path, capsys):
    r, loop_registry = run_loop("flag", tmp_path, 350000)              # reprice, refer, reprice, approve: 2 iterations = bound.max
    assert r.path == ["s1", "s2", "s1", "s2", "s3"] and (r.outcome, r.termination) == ("allow", "completed") and r.notes == []
    rc, o = run_verifier(capsys, "--dir", tmp_path / "loop-run", "--flow-registry", loop_registry, "--methods", METHODS, "--require-convergent")
    assert rc == 0 and "reading:  convergent" in o, o


def test_loop_on_exceed_flag_continues_and_is_flagged(tmp_path, capsys):
    r, loop_registry = run_loop("flag", tmp_path, 450000)              # needs 4 iterations; the soft cap lets it run
    assert r.path == ["s1", "s2"] * 4 + ["s3"] and (r.outcome, r.termination) == ("allow", "completed")
    assert r.notes == ["loop-exceeded: s2 begins iteration 3 > bound.max 2 (on_exceed: flag; the run continues)",
                       "loop-exceeded: s2 begins iteration 4 > bound.max 2 (on_exceed: flag; the run continues)"]
    rc, o = run_verifier(capsys, "--dir", tmp_path / "loop-run", "--flow-registry", loop_registry, "--methods", METHODS)
    assert rc == 0 and "loop-exceeded: s2 ran 4 times > bound.max 2 (on_exceed: flag)" in o, o


def test_loop_on_exceed_fail_ends_the_run_failed(tmp_path, capsys):
    r, loop_registry = run_loop("fail", tmp_path, 400000)
    assert r.path == ["s1", "s2", "s1", "s2"] and (r.outcome, r.termination) == ("error", "failed")
    assert r.notes == ["loop-exceeded: s2 would begin iteration 3 > bound.max 2", "s2 -> outcome error (bound.on_exceed: fail)"]
    rc, o = run_verifier(capsys, "--dir", tmp_path / "loop-run", "--flow-registry", loop_registry, "--methods", METHODS, "--require-convergent")
    assert rc == 0 and "RUN VERDICT: verified" in o and "termination: failed" in o, o
    # the cap taken in place of iteration 3 reads as the declared exit (erratum 2026-11-05), not as s3 absent
    assert "degraded: s2 -> outcome error (bound.on_exceed: fail at bound.max 2)" in o and "reading:  convergent" in o


def test_loop_on_exceed_to_continues_via_on_fail(tmp_path, capsys):
    r, loop_registry = run_loop({"to": "s3"}, tmp_path, 400000)
    assert r.path == ["s1", "s2", "s1", "s2", "s3"] and (r.outcome, r.termination) == ("allow", "completed")
    assert r.via == {"s1": "primary", "s2": "primary", "s3": "on_fail"}
    assert r.notes == ["loop-exceeded: s2 would begin iteration 3 > bound.max 2", "s2 -> s3 (bound.on_exceed)"]
    rc, o = run_verifier(capsys, "--dir", tmp_path / "loop-run", "--flow-registry", loop_registry, "--methods", METHODS, "--require-convergent")
    assert rc == 0, o
    assert "realized: s1 s2 s1 s2 ->s3" in o and "degraded: s2 -> s3 (bound.on_exceed)" in o and "reading:  convergent" in o


def test_loop_on_exceed_outcome_ends_the_run_in_that_outcome(tmp_path, capsys):
    r, loop_registry = run_loop({"outcome": "review"}, tmp_path, 400000)
    assert r.path == ["s1", "s2", "s1", "s2"] and (r.outcome, r.termination) == ("review", "completed")
    assert r.notes == ["loop-exceeded: s2 would begin iteration 3 > bound.max 2", "s2 -> outcome review (bound.on_exceed)"]
    rc, o = run_verifier(capsys, "--dir", tmp_path / "loop-run", "--flow-registry", loop_registry, "--methods", METHODS, "--require-convergent")
    assert rc == 0 and "RUN VERDICT: verified" in o and "outcome: review" in o, o
    assert "degraded: s2 -> outcome review (bound.on_exceed at bound.max 2)" in o and "reading:  convergent" in o


def test_repeat_off_a_loop_cycle_is_refused(tmp_path):
    doc = loop_flow("flag")
    doc["spec"]["steps"][1]["kind"] = "sync"                     # s2 is no loop step: s1 -> s2 -> s1 is a cycle with none on it
    del doc["spec"]["steps"][1]["bound"]
    r, _ = run_loop("flag", tmp_path, 400000, doc=doc)           # s2 refers and names s1 again
    assert r.path == ["s1", "s2"] and (r.outcome, r.termination) == ("error", "failed")
    assert r.notes == ["refused: repeat — s1 ran already and is not on a declared loop step's cycle"]


def test_descriptor_from_path_and_terminal_outcome_from_the_step(factory, tmp_path):
    steps = quote_steps(s6=lambda i: StepResult({"envelope": {"to": i["customer_ref"], "document_id": i["document_id"], "channel": "email"}},
                                                outcome="review"))
    r = FlowRunner(FLOWS / "quote-issue.flow.yaml", steps, factory).run(TRIGGER)
    assert r.outcome == "review" and r.run["manifest"]["outcome"] == "review"
    runner = FlowRunner(CANON, quote_steps(), factory)
    assert runner.flow == {"id": "quote-issue", "version": "2.1.0"} and runner.outcomes == ["allow", "block", "clarify", "review", "error"]
    doc = copy.deepcopy(runner.doc)
    doc["spec"]["steps"] = []
    with pytest.raises(rt.AdapterError, match="declares no steps"):
        FlowRunner(doc, {}, factory)
