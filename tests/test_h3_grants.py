"""H3 — task grants and cancellation propagation (spec/01 "Task grants and
children", verification step 1d part (c); spec/02 gate 2h; paper §4.1 Task
grant, §4.6.3, §5 1d(c), §6.2): `subject.task_grant_commitment` on step
certificates and evidence, `children[]` on a spawning step certificate and on
the run manifest; B13 agreement across the run (reason `grant` on
flow-binding-mismatch); B14 with --runs-dir and the declared
cancel_propagation_s (finding `cancellation-not-propagated`; UNCHECKED
without either). Scope containment is NOT verified."""
import copy
import json

import pytest
from jsonschema import Draft202012Validator

from conftest import (REPO, TRACE, dfl, da, dump, method, run_verifier, ND0_STEPS)

SCHEMA = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
V = Draft202012Validator(SCHEMA)
GRANT = da.sha(da.jcs({"task_id": "task-1", "scope": da.sha(b"scope"), "expiry": "2026-12-31T23:59:59Z"}))
CHILD_GRANT = da.sha(da.jcs({"task_id": "task-1.1", "scope": da.sha(b"narrower"), "expiry": "2026-12-31T23:59:59Z"}))
CHILD = "c" * 32


def errors(doc):
    return sorted(f"{e.json_path}: {e.message}" for e in V.iter_errors(doc))


def parent_run(m, d, trace=TRACE, *, grant=GRANT, termination="cancelled", child_id=CHILD, terminated_at=None):
    """s1 s2 s3 bound to the degraded test flow; s3 spawns a child."""
    for sid in ("s1", "s2"):
        nm, i, o = ND0_STEPS[sid]
        m.step(d, trace, None, "ND0", method(nm), i, o, flow=dfl(sid), trace_id=trace, task_grant=grant)
    nm, i, o = ND0_STEPS["s3"]
    c3 = m.step(d, trace, None, "ND0", method(nm), i, o, flow=dfl("s3"), trace_id=trace, task_grant=grant,
                children=[{"run_id": child_id, "task_grant_commitment": CHILD_GRANT}])
    run = m.close(d, trace, termination=termination, terminated_at=terminated_at)
    return c3, run


def child_run(m, d, child_id=CHILD, *, termination="cancelled"):
    nm, i, o = ND0_STEPS["s3"]
    m.step(d, child_id, "s1", "ND0", method(nm), i, o, trace_id=child_id, task_grant=CHILD_GRANT)
    return m.close(d, child_id, "lookup-agent/0.1.0", termination=termination)


# --- schema ------------------------------------------------------------------------------------

def test_schema_grant_and_children(dminter):
    d = dminter.run_dir("p")
    c3, run = parent_run(dminter, d)
    assert c3["subject"]["task_grant_commitment"] == GRANT and errors(c3) == []
    assert c3["children"] == [{"run_id": CHILD, "task_grant_commitment": CHILD_GRANT}]
    assert run["manifest"]["children"] == c3["children"] and errors(run) == []
    for bad in ([{"run_id": CHILD}], [{"run_id": CHILD, "task_grant_commitment": "x"}],
                [{"run_id": CHILD, "task_grant_commitment": CHILD_GRANT, "scope": "all"}], "c"):
        c = copy.deepcopy(c3); c["children"] = bad
        assert errors(c) != [], bad
        r = copy.deepcopy(run); r["manifest"]["children"] = bad
        assert errors(r) != [], bad
    c = copy.deepcopy(c3); c["subject"]["task_grant_commitment"] = "grant-1"
    assert errors(c) != []
    v01 = copy.deepcopy(c3); v01["dec_version"] = "0.1"; del v01["subject"]["flow"]; del v01["subject"]["trace_id"]
    assert errors(v01) != []                                                     # grant and children are v0.2 fields
    del v01["subject"]["task_grant_commitment"]; del v01["children"]
    assert errors(v01) == []
    r = copy.deepcopy(run); r["dec_version"] = "0.1"; del r["subject"]["flow"]; del r["subject"]["trace_id"]
    for e in r["manifest"]["steps"]:
        del e["flow_step"]
    del r["manifest"]["termination"]; del r["manifest"]["terminated_at"]
    assert errors(r) != []
    del r["manifest"]["children"]
    assert errors(r) == []
    # evidence subjects carry the grant too
    assert "task_grant_commitment" in SCHEMA["$defs"]["evidenceSubject"]["properties"]
    assert "task_grant_commitment" in SCHEMA["$defs"]["humanApproval"]["properties"]["subject"]["properties"]


# --- authority 2h -------------------------------------------------------------------------------

def test_gate_2h_grant_agreement_and_children_aggregation(dminter):
    d = dminter.run_dir("p")
    nm, i, o = ND0_STEPS["s1"]
    dminter.step(d, TRACE, None, "ND0", method(nm), i, o, flow=dfl("s1"), trace_id=TRACE, task_grant=GRANT)
    with pytest.raises(da.PolicyError) as ei:                                  # a different grant
        dminter.step(d, TRACE, None, "ND0", method(nm), i, o, flow=dfl("s2"), trace_id=TRACE, task_grant=CHILD_GRANT)
    assert ei.value.reason == "grant" and "one grant per run" in ei.value.detail
    with pytest.raises(da.PolicyError) as ei:                                  # no grant once the run has one
        dminter.step(d, TRACE, None, "ND0", method(nm), i, o, flow=dfl("s2"), trace_id=TRACE)
    assert ei.value.reason == "grant"
    with pytest.raises(da.PolicyError) as ei:                                  # authorization evidence too
        dminter.auth.authorize_step(TRACE, "s6", decision="allow", policy_version=da.sha(b"p"),
                                    intended_inputs=da.salted_commitment({})[0], task_grant=CHILD_GRANT)
    assert ei.value.reason == "grant"
    rec, _ = dminter.authorize(d, TRACE, "s6", {"a": 1}, trace_id=TRACE, task_grant=GRANT)
    assert rec["subject"]["task_grant_commitment"] == GRANT
    log = [e for e in dminter.store.log_entries() if e["event"] == "refused"]
    assert [e["reason"] for e in log] == ["grant"] * 3
    # a run without a grant stays without one; an unbound run may carry one
    c = dminter.step(d, "r-no-grant", "s1", "ND0", method(nm), i, o)
    assert "task_grant_commitment" not in c["subject"]
    c = dminter.step(d, "r-unbound", "s1", "ND0", method(nm), i, o, task_grant=GRANT)
    assert c["subject"]["task_grant_commitment"] == GRANT


# --- verifier 1d(c): B13 --------------------------------------------------------------------------

def test_b13_grant_disagreement_is_flow_binding_mismatch_grant(dminter, capsys):
    d = dminter.run_dir("p")
    c3, run = parent_run(dminter, d, termination="completed")
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 0 and "(c) grant agreement (B13) checked on 3 member(s)" in out
    assert "(c) children: 1 child run(s); parent not cancelled (B14 not applicable)" in out
    # tamper: s2 carries another grant (re-signed around gate 2h; the chain after it breaks too)
    s2 = json.loads((d / "step-s2.dec.json").read_text()); s2["subject"]["task_grant_commitment"] = CHILD_GRANT
    dminter.resign(s2); dump(d / "step-s2.dec.json", s2)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 1 and "flow-binding-mismatch  step-s2.dec.json: (grant) task_grant_commitment sha256:" in out
    assert "(binding B13: one grant per run)" in out
    # tamper: s2 carries none
    del s2["subject"]["task_grant_commitment"]; dminter.resign(s2); dump(d / "step-s2.dec.json", s2)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 1 and "(grant) the run executes under task grant sha256:" in out and "carries no task_grant_commitment (binding B13)" in out
    # manifest children must aggregate the spawning certificates'
    r = copy.deepcopy(run); r["manifest"]["children"] = []; dminter.resign(r); dump(d / "run.dec.json", r)
    s2["subject"]["task_grant_commitment"] = GRANT                              # restore so only the manifest is wrong
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert "chain-broken           run.dec.json: manifest children[] (0) does not aggregate the spawning step certificates' children[] (1)" in out


# --- verifier 1d(c): B14 --------------------------------------------------------------------------

def test_b14_cancelled_parent_with_child_cancelled_in_time(dminter, degraded_registry, capsys):
    pd, cd, runs = dminter.runs_dir("pair")
    c3, parent = parent_run(dminter, pd)
    child = child_run(dminter, cd)
    assert parent["manifest"]["termination"] == "cancelled" and "terminated_at" in parent["manifest"]
    rc, out = run_verifier(capsys, "--dir", pd, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry,
                           "--runs-dir", runs)
    assert rc == 0, out
    assert f"child              {CHILD}  termination=cancelled  closed={child['issued_at']}" in out
    assert "(c) children: 1 child run(s) of a cancelled parent checked against cancel_propagation_s 30 (B14)" in out
    assert "reading:  convergent" in out and "FINDING" not in out
    # the child verifies on its own (its own chain, its own grant)
    rc, out = run_verifier(capsys, "--dir", cd, "--trust-bundle", dminter.bundle)
    assert rc == 0 and "(c) grant agreement (B13) checked on 1 member(s)" in out
    # <runs-dir>/<run_id>/run.dec.json layout works too
    import shutil
    byid = dminter.tmp / "byid"; (byid / CHILD).mkdir(parents=True)
    shutil.copyfile(cd / "run.dec.json", byid / CHILD / "run.dec.json")
    rc, out = run_verifier(capsys, "--dir", pd, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry, "--runs-dir", byid)
    assert rc == 0 and "FINDING" not in out


def test_b14_unchecked_without_runs_dir_or_declaration(dminter, degraded_registry, capsys):
    pd, cd, runs = dminter.runs_dir("pair")
    parent_run(dminter, pd); child_run(dminter, cd)
    rc, out = run_verifier(capsys, "--dir", pd, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0 and "cancellation propagation (B14) UNCHECKED (no --runs-dir)" in out and "reading:  convergent" in out
    rc, out = run_verifier(capsys, "--dir", pd, "--trust-bundle", dminter.bundle, "--runs-dir", runs)      # no flow: no declaration
    assert rc == 0 and "cancellation propagation (B14) UNCHECKED (no declaration of cancel_propagation_s)" in out
    text = (degraded_registry / "quote-degrade.flow.yaml").read_text().replace("  cancel_propagation_s: 30\n", "")
    (degraded_registry / "quote-degrade.flow.yaml").write_text(text)
    rc, out = run_verifier(capsys, "--dir", pd, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry, "--runs-dir", runs)
    assert rc == 0 and "UNCHECKED (no declaration of cancel_propagation_s)" in out


def test_cancellation_not_propagated_four_ways(dminter, degraded_registry, capsys):
    pd, cd, runs = dminter.runs_dir("pair")
    c3, parent = parent_run(dminter, pd, terminated_at="2026-10-14T12:00:00Z")
    child = child_run(dminter, cd, termination="completed")

    def check(expected):
        rc, out = run_verifier(capsys, "--dir", pd, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry,
                               "--runs-dir", runs)
        assert rc == 3 and out.count("  FINDING ") == 1, out
        assert "FINDING   cancellation-not-propagated run.dec.json: " + expected in out, out
        assert "reading:  divergent(cancellation-not-propagated:" in out
        return out
    # (1) the child completed, but after the window (its issued_at is now, the parent's terminated_at is the morning)
    check(f"child run {CHILD} closed (completed) at {child['issued_at']}, after the parent's cancellation 2026-10-14T12:00:00Z + cancel_propagation_s 30 (binding B14)")
    # (2) the child is still running (termination failed / none): tamper its run certificate around the gate
    r = copy.deepcopy(child); r["manifest"]["termination"] = "failed"          # the termination rule fires before the window
    dminter.resign(r); dump(cd / "run.dec.json", r)
    check(f"child run {CHILD} has termination failed (needs cancelled | completed; binding B14)")
    del r["manifest"]["termination"]; del r["manifest"]["terminated_at"]; dminter.resign(r); dump(cd / "run.dec.json", r)
    check(f"child run {CHILD} has termination unrecorded (needs cancelled | completed; binding B14)")
    # (3) the child's run certificate does not verify: its termination is not evidence
    r["manifest"]["termination"] = "cancelled"; dump(cd / "run.dec.json", r)        # not re-signed
    check(f"child run {CHILD} ({cd / 'run.dec.json'}): its run certificate does not verify (signature invalid)")
    # (4) no run certificate for the child at all: still open, or not supplied
    (cd / "run.dec.json").unlink()
    check(f"child run {CHILD} has no run certificate in --runs-dir (still open, or not supplied) within 30 s of the parent's cancellation at 2026-10-14T12:00:00Z")


def test_parent_cancellation_instant_falls_back_to_issued_at(dminter, degraded_registry, capsys):
    pd, cd, runs = dminter.runs_dir("pair")
    c3, parent = parent_run(dminter, pd)
    child_run(dminter, cd)
    r = copy.deepcopy(parent); del r["manifest"]["terminated_at"]; dminter.resign(r); dump(pd / "run.dec.json", r)
    rc, out = run_verifier(capsys, "--dir", pd, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry, "--runs-dir", runs)
    assert rc == 0 and "FINDING" not in out and "checked against cancel_propagation_s 30" in out


def test_scope_containment_is_not_verified(dminter, degraded_registry, capsys):
    """The child's grant is a digest; nothing here compares scopes."""
    pd, cd, runs = dminter.runs_dir("pair")
    parent_run(dminter, pd)
    nm, i, o = ND0_STEPS["s3"]
    wider = da.sha(b"a grant wider than the parent's - the verifier cannot tell")
    dminter.step(cd, CHILD, "s1", "ND0", method(nm), i, o, trace_id=CHILD, task_grant=wider)
    dminter.close(cd, CHILD, termination="cancelled")
    rc, out = run_verifier(capsys, "--dir", pd, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry, "--runs-dir", runs)
    assert rc == 0 and "FINDING" not in out
