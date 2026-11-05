"""D11 — declared degradation (spec/01 "Run manifest additions", "Reading
extended for declared degradation"; paper §4.4 second readings table, §6.4):
manifest `outcome`, `termination`, `terminated_at`, per-step `via`; the
verifier's B9 reading (declared on_fail edges convergent, latched re-entry
divergent, undeclared outcome divergent, termination cancelled/expired leaves
unrun steps not absent); the authority's closure fields and the
`outcome-undeclared` refusal. The test flow (conftest DEGRADED_FLOW_YAML) has
the running example's degradation edges under its own id."""
import copy
import json

import pytest
from jsonschema import Draft202012Validator

from conftest import REPO, DEGRADED_FLOW_YAML, dfl, da, dump, method, run_verifier, vd, ND0_STEPS, GEN_ENV, ATTEST

SCHEMA = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
V = Draft202012Validator(SCHEMA)


def errors(doc):
    return sorted(f"{e.json_path}: {e.message}" for e in V.iter_errors(doc))


def read(flow, seq, **kw):
    """seq: "s1 s2 ->s6" — `->x` marks an entry reached via on_fail, `[x]` an unbound entry."""
    realized = []
    for tok in seq.split():
        via = "on_fail" if tok.startswith("->") else "primary"
        tok = tok[2:] if via == "on_fail" else tok
        unbound = tok.startswith("[")
        sid = tok.strip("[]")
        realized.append({"step_id": sid, "flow_step": None if unbound else sid, "via": via})
    return vd.conformance_reading(flow, realized, **kw)


# --- schema ---------------------------------------------------------------------

def test_schema_manifest_fields(minter):
    d, certs, run = minter.quote_run("r")
    assert errors(run) == []
    r = copy.deepcopy(run)
    r["manifest"].update({"outcome": "allow", "termination": "completed", "terminated_at": "2026-10-14T12:00:00Z"})
    for m in r["manifest"]["steps"]:
        m["via"] = "primary"
    r["manifest"]["steps"][-1]["via"] = "on_fail"
    assert errors(r) == []
    for bad in ({"termination": "aborted"}, {"outcome": "Allow"}, {"outcome": ""}, {"terminated_at": "yesterday"}):
        r2 = copy.deepcopy(run); r2["manifest"].update(bad)
        assert errors(r2) != [], bad
    r2 = copy.deepcopy(run); r2["manifest"]["steps"][0]["via"] = "retry"
    assert errors(r2) != []
    # a v0.1 run certificate may carry none of them
    r2 = copy.deepcopy(run); r2["dec_version"] = "0.1"; del r2["subject"]["flow"]; del r2["subject"]["trace_id"]
    for m in r2["manifest"]["steps"]:
        del m["flow_step"]
    assert errors(r2) == []
    for bad in ({"outcome": "allow"}, {"termination": "completed"}, {"terminated_at": "2026-10-14T12:00:00Z"}):
        r3 = copy.deepcopy(r2); r3["manifest"].update(bad)
        assert errors(r3) != [], bad
    r3 = copy.deepcopy(r2); r3["manifest"]["steps"][0]["via"] = "primary"
    assert errors(r3) != []
    assert SCHEMA["$defs"]["termination"]["enum"] == ["completed", "failed", "cancelled", "expired"]
    assert SCHEMA["$defs"]["via"]["enum"] == ["primary", "on_fail"]


# --- the six readings of paper §4.4 (second table), as a pure function -------------

def test_declared_on_fail_edge_is_convergent(degraded_flow):
    r = read(degraded_flow, "s1 s2 s3 s4 s5 ->s6", outcome="allow", termination="completed")
    assert r["reading"] == "convergent", r
    assert r["degraded"] == ["s5 -> s6 (on_fail, latched)"]
    assert vd.realized_text(r) == "s1 s2 s3 s4 s5 ->s6"


def test_block_from_the_nd0_gate_is_convergent(degraded_flow):
    r = read(degraded_flow, "s1 s2 s3 s4", outcome="block", termination="completed")
    assert r["reading"] == "convergent", r
    assert r["absent"] == []                       # s5, s6 lie downstream of the taken edge
    assert r["degraded"] == ["s4 -> outcome block (on_fail)"]


def test_review_from_s3_is_convergent_and_downstream_not_absent(degraded_flow):
    r = read(degraded_flow, "s1 s2 s3", outcome="review", termination="completed")
    assert r["reading"] == "convergent" and r["absent"] == []


def test_latched_reentry_is_divergent(degraded_flow):
    r = read(degraded_flow, "s1 s2 s3 s4 s5 ->s6 s5 s6", outcome="allow", termination="completed")
    assert r["reading"] == "divergent"
    assert "latched re-entry: s5 ran at position 7 after the latched on_fail edge s5 -> s6 was taken" in r["divergent"]
    assert "latched re-entry: s6 ran at position 8 after the latched on_fail edge s5 -> s6 was taken" in r["divergent"]


def test_undeclared_outcome_is_divergent(degraded_flow):
    r = read(degraded_flow, "s1 s2 s3 s4 s5 s6", outcome="escalate", termination="completed")
    assert r["reading"] == "divergent"
    assert r["divergent"] == ["outcome: escalate is not among the declared outcomes (allow, block, clarify, review, error)"]


def test_cancelled_run_is_convergent_with_termination_recorded(degraded_flow):
    r = read(degraded_flow, "s1 s2 s3", termination="cancelled")
    assert r["reading"] == "convergent" and r["absent"] == []
    assert r["notes"] == ["termination cancelled recorded: steps not run are not absent"]
    r = read(degraded_flow, "s1 s2 s3", termination="expired")
    assert r["reading"] == "convergent"
    # without the termination recorded the unrun steps are absent, as before
    r = read(degraded_flow, "s1 s2 s3")
    assert r["reading"] == "absent" and r["absent"] == ["s4", "s5", "s6"]
    r = read(degraded_flow, "s1 s2 s3", termination="completed")
    assert r["reading"] == "absent"


# --- further B9 rules --------------------------------------------------------------

def test_via_on_fail_without_a_declared_edge_is_divergent(degraded_flow):
    r = read(degraded_flow, "s1 s2 s3 s4 ->s5 s6", outcome="allow")
    assert r["reading"] == "divergent"
    assert r["divergent"] == ["degradation: s5 at position 5 is reached via on_fail, but the declared flow has no "
                              "on_fail or on_exceed edge s4 -> s5"]
    r = read(degraded_flow, "->s1 s2", outcome="allow")
    assert "degradation: s1 at position 1 is reached via on_fail with no preceding step" in r["divergent"]


def test_outcome_rule_uses_the_default_set_when_outcomes_absent(degraded_flow, canon_flow):
    assert "outcomes" not in canon_flow["spec"] or True        # the committed descriptor may or may not declare them
    flow = copy.deepcopy(degraded_flow); del flow["spec"]["outcomes"]
    assert vd.declared_outcomes(flow) == ["allow", "block", "clarify", "review", "error"]
    assert read(flow, "s1 s2 s3 s4 s5 s6", outcome="review")["reading"] == "convergent"
    assert read(flow, "s1 s2 s3 s4 s5 s6", outcome="escalate")["reading"] == "divergent"
    flow["spec"]["outcomes"] = ["allow", "escalate"]
    assert read(flow, "s1 s2 s3 s4 s5 s6", outcome="escalate")["reading"] == "convergent"
    assert read(flow, "s1 s2 s3 s4 s5 s6", outcome="review")["reading"] == "divergent"


def test_primary_run_ending_in_a_declared_outcome_is_not_an_edge(degraded_flow):
    # outcome review after every step ran on the primary path: declared, convergent, nothing degraded
    r = read(degraded_flow, "s1 s2 s3 s4 s5 s6", outcome="review", termination="completed")
    assert r["reading"] == "convergent" and r["degraded"] == []


def test_on_fail_to_target_is_a_graph_edge_for_order_and_reach(degraded_flow):
    ids, kinds, adj, forward, back, reach, by_id = vd._dag(degraded_flow)
    assert adj["s5"] == ["s6"] and "s6" in reach["s5"]
    flow = copy.deepcopy(degraded_flow)
    # a recovery step reachable only through on_fail.to is not absent on a normal run
    flow["spec"]["steps"][2]["on_fail"] = {"to": "s9"}
    # inserted before s6 (the last step): a trailing step would become s6's linear-default successor
    flow["spec"]["steps"].insert(5, {"id": "s9", "component": "docs.render", "op": "recover", "kind": "sync", "next": ["s6"]})
    r = read(flow, "s1 s2 s3 s4 s5 s6", outcome="allow")
    assert r["reading"] == "convergent" and r["absent"] == []
    # taken: s3 -> s9 -> s6; s4 and s5 were skipped by the declared edge, not absent
    r = read(flow, "s1 s2 s3 ->s9 s6", outcome="allow")
    assert r["reading"] == "convergent" and r["absent"] == [] and r["degraded"] == ["s3 -> s9 (on_fail)"]
    # a latched edge to a recovery step: continuing on the primary path FROM the target is not a re-entry
    flow["spec"]["steps"][2]["on_fail"] = {"to": "s9", "latch": True}
    r = read(flow, "s1 s2 s3 ->s9 s6", outcome="allow")
    assert r["reading"] == "convergent"
    r = read(flow, "s1 s2 s3 ->s9 s4", outcome="allow")
    assert "latched re-entry: s4 ran at position 5 after the latched on_fail edge s3 -> s9 was taken" in r["divergent"]


def test_loop_on_exceed_in_object_form_reads_like_on_fail():
    import yaml
    from test_conformance import LOOP_FLOW
    flow = copy.deepcopy(LOOP_FLOW)
    flow["spec"]["steps"][2]["bound"]["on_exceed"] = {"outcome": "error"}
    exceeded = "s1 s2 s3 s2 s3 s2 s3 s2 s3"
    r = read(flow, exceeded, outcome="error", termination="failed")
    assert r["reading"] == "convergent", r
    assert r["degraded"] == ["s3 -> outcome error (bound.on_exceed after 4 iterations)"]
    assert r["absent"] == []                                  # s4, s5 lie downstream of the taken edge
    r = read(flow, exceeded + " s4 s5", outcome="allow")
    assert r["reading"] == "divergent" and "did not end in the declared on_exceed outcome error" in r["divergent"][0]
    flow["spec"]["steps"][2]["bound"]["on_exceed"] = "fail"   # the keyword keeps its v0.2 failed-run reading
    assert read(flow, exceeded, outcome="error")["reading"] == "failed-run"
    assert yaml is not None


def test_loop_cap_taken_in_place_of_iteration_max_plus_one():
    """Erratum 2026-11-05: a hard-capped runtime never begins iteration
    max + 1 — the {outcome} / fail exit is taken in its place, so the loop
    step's count is max and it is the run's last entry."""
    from test_conformance import LOOP_FLOW
    flow = copy.deepcopy(LOOP_FLOW)
    flow["spec"]["steps"][2]["bound"]["on_exceed"] = {"outcome": "error"}
    capped = "s1 s2 s3 s2 s3 s2 s3"                                   # s3 ran 3 times = bound.max, last entry
    r = read(flow, capped, outcome="error", termination="completed")
    assert r["reading"] == "convergent", r
    assert r["degraded"] == ["s3 -> outcome error (bound.on_exceed at bound.max 3)"] and r["absent"] == []
    r = read(flow, capped, outcome="allow")                            # within the bound, the run just stopped: s4 s5 absent
    assert r["reading"] == "absent" and r["absent"] == ["s4", "s5"] and r["degraded"] == []
    r = read(flow, "s1 s2 s3 s2 s3", outcome="error")                 # below the bound there is no exceedance to exit on
    assert r["reading"] == "absent" and r["degraded"] == []
    flow["spec"]["steps"][2]["bound"]["on_exceed"] = "fail"           # fail ≡ {outcome: error} at the cap …
    r = read(flow, capped, outcome="error", termination="failed")
    assert r["reading"] == "convergent" and r["degraded"] == ["s3 -> outcome error (bound.on_exceed: fail at bound.max 3)"]
    assert read(flow, capped + " s2 s3", outcome="error")["reading"] == "failed-run"     # … and keeps its reading beyond it
    flow["spec"]["steps"][2]["bound"]["on_exceed"] = "flag"
    assert read(flow, capped, outcome="error")["reading"] == "absent"  # flag declares no exit


def test_wave2_tuple_input_still_works(canon_flow):
    r = vd.conformance_reading(canon_flow, [("s1", "s1"), ("s2", "s2"), ("x", None)])
    assert r["reading"] == "divergent" and vd.realized_text(r) == "s1 s2 [x]"
    assert r["degraded"] == [] and r["outcome"] is None


# --- authority: closure fields -------------------------------------------------------

def test_issue_run_writes_outcome_termination_via(dminter):
    d, certs, run = dminter.quote_run("r", flow_id="quote-degrade", version="1.0.0",
                                      closure={"outcome": "allow", "termination": "completed", "via": {"s6": "on_fail"}})
    m = run["manifest"]
    assert m["outcome"] == "allow" and m["termination"] == "completed"
    assert m["terminated_at"] == run["issued_at"]                       # the authority's clock at closure
    assert [e["via"] for e in m["steps"]] == ["primary"] * 5 + ["on_fail"]
    assert errors(run) == []
    log = [e for e in dminter.store.log_entries() if e["event"] == "run-closed"][-1]
    assert log["outcome"] == "allow" and log["termination"] == "completed" and "terminated_at" in log
    # a reported terminated_at is kept; without `via` no entry carries it; without the fields the shape is v0.2-as-before
    d, certs, run = dminter.quote_run("r2", trace="1" * 32, flow_id="quote-degrade", version="1.0.0",
                                      closure={"termination": "cancelled", "terminated_at": "2026-10-14T00:00:00Z"})
    assert run["manifest"]["terminated_at"] == "2026-10-14T00:00:00Z" and "outcome" not in run["manifest"]
    assert all("via" not in e for e in run["manifest"]["steps"])
    d, certs, run = dminter.quote_run("r3", trace="2" * 32, flow_id="quote-degrade", version="1.0.0")
    assert set(run["manifest"]) == {"agent_version", "steps"}


def test_issue_run_refuses_undeclared_outcome_and_bad_values(dminter):
    d, certs, run = dminter.quote_run("r", flow_id="quote-degrade", version="1.0.0")   # closes once...
    with pytest.raises(da.PolicyError) as ei:                                            # ...and can be re-closed for the test
        dminter.auth.issue_run("4bf92f3577b34da6a3ce929d0e0e4736", "a/1", outcome="escalate")
    assert ei.value.reason == "outcome-undeclared" and "allow, block, clarify, review, error" in ei.value.detail
    with pytest.raises(da.PolicyError) as ei:
        dminter.auth.issue_run("4bf92f3577b34da6a3ce929d0e0e4736", "a/1", termination="aborted")
    assert ei.value.reason == "schema"
    with pytest.raises(da.PolicyError) as ei:
        dminter.auth.issue_run("4bf92f3577b34da6a3ce929d0e0e4736", "a/1", via={"s6": "retry"})
    assert ei.value.reason == "schema"
    # an unbound run has no declaration: any outcome is recorded
    name, i, o = ND0_STEPS["s4"]
    dminter.step(dminter.run_dir("u"), "r-u", "s4", "ND0", method(name), i, o)
    run = dminter.auth.issue_run("r-u", "a/1", outcome="escalate", termination="completed")
    assert run["manifest"]["outcome"] == "escalate"


# --- end to end through the verifier ---------------------------------------------------

def test_end_to_end_degraded_and_reentry_runs(dminter, degraded_registry, capsys):
    d, certs, run = dminter.quote_run("ok", flow_id="quote-degrade", version="1.0.0",
                                      closure={"outcome": "allow", "termination": "completed", "via": {"s6": "on_fail"}})
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0, out
    assert "realized: s1 s2 s3 s4 s5 ->s6" in out
    assert "manifest: outcome: allow  termination: completed at " in out
    assert "degraded: s5 -> s6 (on_fail, latched)" in out
    assert "reading:  convergent" in out
    # the same run re-entering s5 and s6 after the latch: divergent (and the repeats are reported too)
    d2, certs2, run2 = dminter.quote_run("re", trace="a" * 32, flow_id="quote-degrade", version="1.0.0",
                                         steps=("s1", "s2", "s3", "s4", "s5", "s6", "s5", "s6"),
                                         closure={"outcome": "allow", "termination": "completed", "via": {"s6": "on_fail"}})
    rc, out = run_verifier(capsys, "--dir", d2, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry,
                           "--require-convergent")
    assert rc == 2 and "RUN VERDICT: verified" in out
    assert "latched re-entry: s5 ran at position 7" in out
    # a manifest without outcome/termination: the rules have nothing to read and are not reported as passed
    d3, certs3, run3 = dminter.quote_run("plain", trace="b" * 32, flow_id="quote-degrade", version="1.0.0")
    rc, out = run_verifier(capsys, "--dir", d3, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0 and "manifest: no outcome / termination recorded" in out and "not passed" in out
    assert "reading:  convergent" in out


def test_end_to_end_block_and_cancelled(dminter, degraded_registry, capsys):
    d, certs, run = dminter.quote_run("blk", flow_id="quote-degrade", version="1.0.0", steps=("s1", "s2", "s3", "s4"),
                                      closure={"outcome": "block", "termination": "completed", "via": {}})
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0 and "reading:  convergent" in out and "degraded: s4 -> outcome block (on_fail)" in out
    d2, certs2, run2 = dminter.quote_run("can", trace="c" * 32, flow_id="quote-degrade", version="1.0.0",
                                         steps=("s1", "s2", "s3"), closure={"termination": "cancelled"})
    rc, out = run_verifier(capsys, "--dir", d2, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0 and "reading:  convergent" in out
    assert "note:     termination cancelled recorded: steps not run are not absent" in out
    assert "manifest: termination: cancelled at " in out


def test_degraded_test_flow_mirrors_the_running_example_edges(degraded_flow):
    steps = {s["id"]: s for s in degraded_flow["spec"]["steps"]}
    assert steps["s3"]["on_fail"] == {"outcome": "review"}
    assert steps["s4"]["on_fail"] == {"outcome": "block"} and steps["s4"]["nd_class"] == "ND0"
    assert steps["s5"]["on_fail"] == {"to": "s6", "latch": True}
    assert steps["s6"]["effect"] is True and steps["s6"]["attempts"] == {"max": 3, "on_exceed": {"outcome": "error"}}
    assert degraded_flow["spec"]["cancel_propagation_s"] == 30 and degraded_flow["spec"]["max_decision_age_s"] == 300
    assert "quote-issue" not in DEGRADED_FLOW_YAML.split("\n")[3]        # its own id: never the canonical descriptor
    assert vd.degradation_edges(steps["s6"]) == [("attempts.on_exceed", "outcome", "error", False)]
    assert vd.degradation_edges(steps["s5"]) == [("on_fail", "to", "s6", True)]
    assert GEN_ENV and ATTEST and dump and dfl("s1")["id"] == "quote-degrade"
