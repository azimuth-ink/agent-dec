"""H4 — completion evidence, attempts and reconciliation (spec/01 "Completion
evidence", "Verification step 1d" part (d), "Reading extended" attempts
collapse; spec/02 gate 2i and the closure rule; paper §4.6.4, §5 1d(d),
§6.4 Attempts): the `kind: completion` artifact, `subject.idempotency_key_commitment`
/ `subject.attempt_id`, the chain walk across kinds, finding
`retry-without-reconciliation` (B17), the informational note
`completion-missing` and the manifest's `completion: none`, the authority's
refusals (`retry-without-reconciliation`, `attempts-exceeded`,
`completion-missing`, `completion-unmatched`), and the attempt-collapsing
conformance reading against the declared `attempts.max`."""
import copy
import json

import pytest
from jsonschema import Draft202012Validator

from conftest import (REPO, TRACE, dfl, da, dump, method, run_verifier, vd, ND0_STEPS, DET_ENV, REPLAY)

SCHEMA = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
V = Draft202012Validator(SCHEMA)
KEY = da.sha(b"idempotency-key-commitment-for-tests")
S6 = ND0_STEPS["s6"]


def errors(doc):
    return sorted(f"{e.json_path}: {e.message}" for e in V.iter_errors(doc))


def effect_run(m, name, trace=TRACE, *, completions=("completed",), attempts=1, closure=None, flow=True):
    """s1-s5 then s6 as an effect step with `attempts` certificates; each
    attempt n gets the completions listed (a tuple per attempt, or one tuple
    applied to attempt 1 only). Returns (dir, run)."""
    d = m.run_dir(name)
    for sid in ("s1", "s2", "s3", "s4"):
        nm, i, o = ND0_STEPS[sid]
        m.step(d, trace, sid, "ND0", method(nm), i, o, **({"flow": dfl(sid)} if flow else {}), trace_id=trace)
    from conftest import GEN_ENV, ATTEST
    m.step(d, trace, "s5", "ND2", {"ref": "prompts/quote-document", "version": "1.0.0", "digest": da.sha(b"qd")},
           {"t": 1}, {"document_id": "doc-1"}, GEN_ENV, ATTEST, **({"flow": dfl("s5")} if flow else {}), trace_id=trace)
    per_attempt = completions if completions and isinstance(completions[0], tuple) else (completions,)
    for n in range(1, attempts + 1):
        nm, i, o = S6
        _, intended = m.authorize(d, trace, "s6", i, attempt=n, **({"flow": dfl("s6")} if flow else {}), trace_id=trace,
                                  idempotency_key=KEY)
        m.step(d, trace, "s6", "ND0", method(nm), i, o, **({"flow": dfl("s6")} if flow else {}), trace_id=trace,
               effect=True, idempotency_key=KEY, attempt=n, intended=intended)
        for st in (per_attempt[n - 1] if n - 1 < len(per_attempt) else ()):
            m.complete(d, trace, "s6", st, {"delivered": st == "completed"}, external_ref={"message_id": "m-1"},
                       **({"flow": dfl("s6")} if flow else {}), trace_id=trace, idempotency_key=KEY, attempt=n)
    run = m.close(d, trace, **(closure or {}))
    return d, run


# --- schema ------------------------------------------------------------------------

def test_schema_completion_and_attempt_fields(dminter):
    d, run = effect_run(dminter, "r")
    comp = json.loads((d / "completion-s6.dec.json").read_text())
    assert comp["kind"] == "completion" and comp["status"] == "completed" and errors(comp) == []
    assert comp["subject"]["idempotency_key_commitment"] == KEY and comp["subject"]["attempt_id"] == 1
    assert comp["chain"]["position"] == 8 and "external_ref_commitment" in comp     # s1-s5, authorization 6, s6 7, completion 8
    s6 = json.loads((d / "step-s6.dec.json").read_text())
    assert s6["subject"]["idempotency_key_commitment"] == KEY and s6["subject"]["attempt_id"] == 1
    assert run["head"] == da.cert_digest(comp)                       # head = last member of any kind
    assert len(run["manifest"]["steps"]) == 6                         # manifest lists step certificates only
    for bad in ({"status": "done"}, {"kind": "completed"}, {"dec_version": "0.1"}, {"extra": 1}):
        c = copy.deepcopy(comp); c.update(bad)
        assert errors(c) != [], bad
    c = copy.deepcopy(comp); del c["subject"]["attempt_id"]
    assert errors(c) != []                                            # attempt_id present iff the key is
    c = copy.deepcopy(comp); del c["subject"]["idempotency_key_commitment"]
    assert errors(c) != []
    c = copy.deepcopy(comp); c["subject"]["class"] = "ND0"
    assert errors(c) != []                                            # evidence subjects carry no class
    c = copy.deepcopy(s6); del c["subject"]["attempt_id"]
    assert errors(c) != []
    c = copy.deepcopy(s6); c["subject"]["attempt_id"] = 0
    assert errors(c) != []
    c = copy.deepcopy(s6); c["dec_version"] = "0.1"; del c["subject"]["flow"]; del c["subject"]["trace_id"]
    assert errors(c) != []                                            # a v0.1 certificate carries no attempt fields
    r = copy.deepcopy(run); r["manifest"]["steps"][5]["completion"] = {"status": "none", "reason": "closed before the report"}
    assert errors(r) == []
    r = copy.deepcopy(run); r["manifest"]["steps"][5]["completion"] = {"status": "completed", "reason": "x"}
    assert errors(r) != []
    assert SCHEMA["$defs"]["completionStatus"]["enum"] == ["completed", "failed", "unknown", "reconciled"]
    assert "#/$defs/completionEvidence" in json.dumps(SCHEMA["oneOf"])


# --- verifier: chain across kinds, 1d(d) ---------------------------------------------

def test_chain_walk_crosses_kinds_and_completion_is_listed(dminter, degraded_registry, capsys):
    d, run = effect_run(dminter, "r")
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0, out
    assert "(6 step certificate(s) + 2 evidence artifact(s) + run certificate)" in out
    assert "verified-replayed  s6  class=ND0  method=methods/notification-envelope@1.0.0  flow=quote-degrade@1.0.0/s6  attempt=1" in out
    assert "completion         s6  status=completed  attempt=1  completion-s6.dec.json  external_ref committed" in out
    assert "(d) completion/attempts checked on 1 effect step(s)" in out
    assert "RUN VERDICT: verified" in out and "NOTE" not in out and "FINDING" not in out
    # tamper with the completion: its signature fails and the chain after it (the head) breaks
    comp = json.loads((d / "completion-s6.dec.json").read_text()); comp["status"] = "failed"
    dump(d / "completion-s6.dec.json", comp)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 1 and "signature-invalid      completion-s6.dec.json" in out and "head does not match" in out


def test_completion_missing_is_a_note_and_completion_none_is_the_alternative(dminter, capsys):
    # the authority refuses to close silently over a missing completion...
    d = dminter.run_dir("r")
    nm, i, o = S6
    _, intended = dminter.authorize(d, TRACE, "s6", i, trace_id=TRACE, idempotency_key=KEY)
    dminter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE, effect=True, idempotency_key=KEY, attempt=1,
                 intended=intended)
    with pytest.raises(da.PolicyError) as ei:
        dminter.auth.issue_run(TRACE, "a/1")
    assert ei.value.reason == "completion-missing"
    # ...and writes completion: none with the runtime's reason when given
    run = dminter.close(d, TRACE, completion_none={"s6": "component report never arrived; run closed by operator"})
    assert run["manifest"]["steps"][0]["completion"] == {"status": "none", "reason": "component report never arrived; run closed by operator"}
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 0 and "completion-missing" not in out
    # a run closed around the gate without either is the informational note completion-missing, not a failure
    r = copy.deepcopy(run); del r["manifest"]["steps"][0]["completion"]; dminter.resign(r); dump(d / "run.dec.json", r)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 0
    assert "NOTE      completion-missing     step-s6.dec.json: effect step s6 attempt 1 has no completion evidence" in out
    assert "RUN VERDICT: verified" in out


def test_completion_none_beside_completion_evidence_is_chain_broken(dminter, capsys):
    d, run = effect_run(dminter, "r")
    r = copy.deepcopy(run); r["manifest"]["steps"][5]["completion"] = {"status": "none", "reason": "lie"}
    dminter.resign(r); dump(d / "run.dec.json", r)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 1 and "chain-broken           run.dec.json: manifest entry s6 records completion: none although completion evidence follows" in out


def test_retry_after_failed_or_reconciled_is_clean(dminter, degraded_registry, capsys):
    d, run = effect_run(dminter, "r", completions=(("failed",), ("completed",)), attempts=2,
                        closure={"outcome": "allow", "termination": "completed", "via": {}})
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0 and "FINDING" not in out, out
    assert "realized: s1 s2 s3 s4 s5 s6×2" in out and "reading:  convergent" in out   # attempts collapse into one s6
    assert (d / "step-s6.attempt-2.dec.json").exists() and (d / "disclosure" / "s6.attempt-2-inputs.json").exists()
    assert "verified-replayed  s6  class=ND0  method=methods/notification-envelope@1.0.0  flow=quote-degrade@1.0.0/s6  attempt=2" in out
    d2, run2 = effect_run(dminter, "r2", trace="0" * 32, completions=(("unknown", "reconciled"), ("completed",)), attempts=2)
    rc, out = run_verifier(capsys, "--dir", d2, "--trust-bundle", dminter.bundle)
    assert rc == 0 and "FINDING" not in out


def test_retry_without_reconciliation_is_the_finding_and_exit_3(dminter, capsys):
    # the authority refuses attempt 2 after unknown...
    d = dminter.run_dir("r")
    nm, i, o = S6
    _, intended = dminter.authorize(d, TRACE, "s6", i, trace_id=TRACE, idempotency_key=KEY)
    dminter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE, effect=True, idempotency_key=KEY, attempt=1,
                 intended=intended)
    dminter.complete(d, TRACE, "s6", "unknown", {"error": "timeout"}, trace_id=TRACE, idempotency_key=KEY, attempt=1)
    _, intended2 = dminter.authorize(d, TRACE, "s6", i, attempt=2, trace_id=TRACE, idempotency_key=KEY)
    with pytest.raises(da.PolicyError) as ei:
        dminter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE, effect=True, idempotency_key=KEY, attempt=2,
                     intended=intended2)
    assert ei.value.reason == "retry-without-reconciliation" and "seen: unknown" in ei.value.detail
    # ...and with no completion at all; attempt 1 itself never needs a predecessor
    other = dminter.run_dir("other")
    _, intended_o = dminter.authorize(other, "r-other", "s6", i, attempt=2, idempotency_key=KEY)
    with pytest.raises(da.PolicyError):
        dminter.step(other, "r-other", "s6", "ND0", method(nm), i, o, effect=True, idempotency_key=KEY, attempt=2, intended=intended_o)
    # signed around the gate: the verifier reports exactly the finding, evidence verified, exit 3
    a1 = json.loads((d / "step-s6.dec.json").read_text())
    authz2 = json.loads((d / "authorization-s6.attempt-2.dec.json").read_text())
    a2 = copy.deepcopy(a1); a2["subject"]["attempt_id"] = 2; a2["inputs"] = intended2[0]
    a2["chain"] = {"position": 5, "prev": da.cert_digest(authz2)}
    dminter.resign(a2); dump(d / "step-s6.attempt-2.dec.json", a2)
    disc = json.loads((d / "disclosure" / "s6-inputs.json").read_text())
    dump(d / "disclosure" / "s6.attempt-2-inputs.json", {"payload": disc["payload"], "salt": intended2[1]})
    import shutil
    shutil.copyfile(d / "disclosure" / "s6-outputs.json", d / "disclosure" / "s6.attempt-2-outputs.json")
    members = dminter.auth._members(TRACE) + [a2]
    dminter.auth._chains[TRACE] = (len(members) + 1, da.cert_digest(a2), members)   # continue through the authority
    dminter.complete(d, TRACE, "s6", "completed", {"delivered": True}, trace_id=TRACE, idempotency_key=KEY, attempt=2)
    dminter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 3, out
    assert out.count("  FINDING ") == 1 and "  FAILED " not in out and "NOTE" not in out
    assert ("FINDING   retry-without-reconciliation step-s6.attempt-2.dec.json: attempt 2 of s6 is not preceded by a "
            "completion for attempt 1 with status failed | reconciled (binding B17; completions seen for attempt 1: unknown)") in out
    assert "RUN VERDICT: NOT CLEAN — evidence verified (run " in out
    assert "1 finding(s) from steps 1c/1d: retry-without-reconciliation" in out
    # a finding never hides an evidence failure: break a signature and the verdict is FAILED, the finding still listed
    a1["issued_at"] = "2026-10-14T00:00:00Z"; dump(d / "step-s6.dec.json", a1)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 1 and "RUN VERDICT: FAILED" in out and "also 1 finding(s) from steps 1c/1d: retry-without-reconciliation" in out


# --- authority: gate 2i --------------------------------------------------------------

def test_gate_2i_attempts_exceeded_and_completion_unmatched(dminter):
    d = dminter.run_dir("r")
    nm, i, o = S6

    def authorized(n):
        return dminter.authorize(d, TRACE, None, i, attempt=n, flow=dfl("s6"), trace_id=TRACE, idempotency_key=KEY)[1]
    for n, st in ((1, "failed"), (2, "failed"), (3, "failed")):
        dminter.step(d, TRACE, None, "ND0", method(nm), i, o, flow=dfl("s6"), trace_id=TRACE, idempotency_key=KEY, attempt=n,
                     intended=authorized(n))
        dminter.complete(d, TRACE, None, st, {"delivered": False}, flow=dfl("s6"), trace_id=TRACE, idempotency_key=KEY, attempt=n)
    with pytest.raises(da.PolicyError) as ei:
        dminter.step(d, TRACE, None, "ND0", method(nm), i, o, flow=dfl("s6"), trace_id=TRACE, idempotency_key=KEY, attempt=4,
                     intended=authorized(4))
    assert ei.value.reason == "attempts-exceeded" and "attempts.max 3" in ei.value.detail
    with pytest.raises(da.PolicyError) as ei:                       # a completion with no certificate before it
        dminter.auth.complete_step(TRACE, "s6", status="completed", outputs_commitment=da.salted_commitment({})[0],
                                   idempotency_key=KEY, attempt=9)
    assert ei.value.reason == "completion-unmatched"
    with pytest.raises(da.PolicyError) as ei:
        dminter.auth.complete_step(TRACE, "s6", status="done", outputs_commitment=da.salted_commitment({})[0],
                                   idempotency_key=KEY, attempt=1)
    assert ei.value.reason == "schema"
    with pytest.raises(da.PolicyError) as ei:                       # attempt without a key
        dminter.step(d, TRACE, "s7", "ND0", method(nm), i, o, trace_id=TRACE, attempt=2)
    assert ei.value.reason == "schema"
    # the effect flag is inferred from the declaration: s6 of the degraded flow is effect: true (so 2f applies)
    with pytest.raises(da.PolicyError) as ei:
        dminter.step(d, "r-infer", None, "ND0", method(nm), i, o, flow=dfl("s6"), trace_id=None, idempotency_key=KEY)
    assert ei.value.reason == "effect-without-authorization"
    intended = dminter.authorize(d, "r-infer", None, i, flow=dfl("s6"), idempotency_key=KEY)[1]
    c = dminter.step(d, "r-infer", None, "ND0", method(nm), i, o, flow=dfl("s6"), trace_id=None, idempotency_key=KEY, intended=intended)
    assert c["subject"]["attempt_id"] == 1
    assert [e["event"] for e in dminter.store.log_entries() if e["event"] == "completed"] == ["completed"] * 3
    assert all(r["reason"] in ("attempts-exceeded", "completion-unmatched", "schema", "effect-without-authorization")
               for r in dminter.store.log_entries() if r["event"] == "refused")


def test_v01_shape_and_unbound_runs_are_untouched(minter, capsys):
    d = minter.run_dir("x")
    nm, i, o = ND0_STEPS["s4"]
    c = minter.step(d, "r-1", "s4", "ND0", method(nm), i, o)
    assert "idempotency_key_commitment" not in c["subject"] and "attempt_id" not in c["subject"]
    r = minter.close(d, "r-1")
    assert set(r["manifest"]) == {"agent_version", "steps"} and "completion" not in r["manifest"]["steps"][0]
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert rc == 0 and "no effect step in this run (step 1d not applicable)" in out


# --- conformance: attempts collapse and attempts.max --------------------------------------

def read(flow, entries, **kw):
    return vd.conformance_reading(flow, entries, **kw)


def s6_entries(n, key=KEY, via="primary"):
    base = [{"step_id": s, "flow_step": s, "via": "primary"} for s in ("s1", "s2", "s3", "s4", "s5")]
    return base + [{"step_id": "s6", "flow_step": "s6", "via": via if a == 1 else "primary", "key": key, "attempt": a}
                   for a in range(1, n + 1)]


def test_attempts_collapse_within_max(degraded_flow):
    r = read(degraded_flow, s6_entries(2), outcome="allow", termination="completed")
    assert r["reading"] == "convergent" and r["divergent"] == []
    assert vd.realized_text(r) == "s1 s2 s3 s4 s5 s6×2"
    assert r["entries"][-1]["attempts"] == 2
    r = read(degraded_flow, s6_entries(3), outcome="allow")
    assert r["reading"] == "convergent"


def test_attempts_exceeded_follows_on_exceed(degraded_flow):
    r = read(degraded_flow, s6_entries(4), outcome="error", termination="failed")
    assert r["reading"] == "convergent", r
    assert r["degraded"] == ["s6 -> outcome error (attempts.on_exceed after 4 attempts)"]
    r = read(degraded_flow, s6_entries(4), outcome="allow", termination="completed")
    assert r["reading"] == "divergent"
    assert r["divergent"] == ["attempts-exceeded: s6 ran 4 attempts > attempts.max 3 and the run did not end in the "
                              "declared on_exceed outcome error (outcome: allow)"]
    # on_exceed {to}: the run must continue at that step via on_fail
    flow = copy.deepcopy(degraded_flow)
    flow["spec"]["steps"][5]["attempts"]["on_exceed"] = {"to": "s5"}
    r = read(flow, s6_entries(4) + [{"step_id": "s5", "flow_step": "s5", "via": "on_fail"}], outcome="allow")
    assert "attempts-exceeded" not in "".join(r["divergent"]) and "s6 -> s5 (attempts.on_exceed)" in r["degraded"]
    r = read(flow, s6_entries(4), outcome="allow")
    assert "attempts-exceeded: s6 ran 4 attempts > attempts.max 3 and the run did not continue at the declared on_exceed step s5 via on_fail" in r["divergent"]


def test_attempts_exit_taken_at_the_bound(degraded_flow):
    """Erratum 2026-11-05: gate 2i refuses attempt max + 1, so in a gated
    chain the on_exceed edge is taken when attempt max has failed — the
    count reaches the bound and the run ends in the declared outcome (or
    continues at the declared step via on_fail)."""
    r = read(degraded_flow, s6_entries(3), outcome="error", termination="completed")
    assert r["reading"] == "convergent" and r["absent"] == [], r
    assert r["degraded"] == ["s6 -> outcome error (attempts.on_exceed after 3 attempts)"]
    r = read(degraded_flow, s6_entries(3), outcome="allow")           # the third attempt completed: no exit, nothing noted
    assert r["reading"] == "convergent" and r["degraded"] == []
    r = read(degraded_flow, s6_entries(2), outcome="error")           # below the bound: the outcome is not the exit's
    assert r["degraded"] == []
    flow = copy.deepcopy(degraded_flow)
    flow["spec"]["steps"][5]["attempts"]["on_exceed"] = {"to": "s5"}
    r = read(flow, s6_entries(3) + [{"step_id": "s5", "flow_step": "s5", "via": "on_fail"}], outcome="allow")
    assert "s6 -> s5 (attempts.on_exceed)" in r["degraded"] and "attempts-exceeded" not in "".join(r["divergent"])


def test_repeats_without_a_shared_key_do_not_collapse(degraded_flow):
    entries = s6_entries(1) + [{"step_id": "s6", "flow_step": "s6", "via": "primary", "key": da.sha(b"other"), "attempt": 1}]
    r = read(degraded_flow, entries, outcome="allow")
    assert r["reading"] == "divergent" and "repeat: s6 ran 2 times" in r["divergent"][0]
    entries = s6_entries(1) + [{"step_id": "s6", "flow_step": "s6", "via": "primary", "key": KEY, "attempt": 1}]
    r = read(degraded_flow, entries, outcome="allow")                 # same attempt id twice: not increasing
    assert r["reading"] == "divergent"
    assert DET_ENV and REPLAY
