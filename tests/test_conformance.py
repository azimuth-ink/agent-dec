"""The conformance reading (spec/01 "Conformance reading of the manifest";
paper §4.4 readings table, §6.4): the four readings of the paper on the
canonical quote-issue flow, choice branches, and the loop rules on the
companion repository's bounded-loop flow (quote-reprice) — as a pure
function and end to end through the verifier on minted runs."""
import copy

import pytest
import yaml

from conftest import FLOWS, run_verifier, vd

LOOP_FLOW = yaml.safe_load("""
apiVersion: flow.spec/v0.2
kind: Flow
metadata: { id: quote-reprice, name: "Retail quote re-pricing (bounded loop)", version: 1.0.0,
            owner: { business: retail-products, technical: team-quotes }, criticality: P1 }
spec:
  trigger: { type: event }
  steps:
    - { id: s1, component: identity.session,      op: authorize, kind: sync, next: [s2] }
    - { id: s2, component: payments.quote-engine, op: reprice,   kind: sync, next: [s3] }
    - { id: s3, component: risk.limits-check,     op: evaluate,  kind: loop,
        bound: { max: 3, on_exceed: flag }, nd_class: ND0,
        method: { ref: methods/limits-check, version: 3.1.0, digest: "sha256:fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6" },
        next: [s2, s4] }
    - { id: s4, component: docs.render,           op: generate,  kind: async, nd_class: ND2, next: [s5] }
    - { id: s5, component: notify.customer,       op: deliver,   kind: async }
  telemetry: { required_signals: [trace] }
""")

CHOICE_FLOW = yaml.safe_load("""
apiVersion: flow.spec/v0.2
kind: Flow
metadata: { id: route, name: "choice", version: 1.0.0, owner: { business: b, technical: t }, criticality: P2 }
spec:
  trigger: { type: event }
  steps:
    - { id: a, component: x.a, op: start, kind: choice, next: [b, c] }
    - { id: b, component: x.b, op: left,  kind: sync,   next: [d] }
    - { id: c, component: x.c, op: right, kind: sync,   next: [d] }
    - { id: d, component: x.d, op: end,   kind: sync }
  telemetry: { required_signals: [trace] }
""")


def read(flow, seq):
    """seq: list of step ids; "[x]" denotes an unbound entry with step_id x."""
    realized = [(s.strip("[]"), None if s.startswith("[") else s) for s in seq.split()]
    return vd.conformance_reading(flow, realized)


@pytest.fixture
def quote(canon_flow):
    return canon_flow


# --- the four readings of paper §4.4 ------------------------------------------

def test_convergent(quote):
    r = read(quote, "s1 s2 s3 s4 s5 s6")
    assert r["reading"] == "convergent" and vd.format_reading(r) == "convergent"


def test_absent_s4(quote):
    r = read(quote, "s1 s2 s3 s5 s6")
    assert r["reading"] == "absent" and r["absent"] == ["s4"]
    assert vd.format_reading(r) == "absent(declared-not-run: s4)"


def test_divergent_off_plan_unbound_step(quote):
    r = read(quote, "s1 s2 s3 s4 [web-search] s5 s6")
    assert r["reading"] == "divergent"
    assert r["divergent"] == ["off-plan: [web-search] at position 5 is unbound (no subject.flow)"]
    assert vd.realized_text(r) == "s1 s2 s3 s4 [web-search] s5 s6"


def test_divergent_repeat_without_loop(quote):
    r = read(quote, "s1 s2 s3 s4 s3 s4 s5 s6")
    assert r["reading"] == "divergent"
    assert r["divergent"] == ["repeat: s3 ran 2 times without a declared loop step on its cycle",
                              "repeat: s4 ran 2 times without a declared loop step on its cycle"]
    assert r["absent"] == []


# --- further rules ------------------------------------------------------------

def test_divergent_undeclared_bound_step(quote):
    r = read(quote, "s1 s2 s3 s4 s9 s5 s6")
    assert r["reading"] == "divergent"
    assert "off-plan: s9 at position 5 is not a step of the declared flow" in r["divergent"]


def test_divergent_order(quote):
    r = read(quote, "s1 s2 s4 s3 s5 s6")
    assert r["reading"] == "divergent"
    assert r["divergent"] == ["order: s4 precedes s3, but the declared flow has s3 -> s4"]


def test_divergent_takes_precedence_over_absent(quote):
    r = read(quote, "s1 s2 s3 s3 s5 s6")        # the negative example's shape
    assert r["reading"] == "divergent" and r["absent"] == ["s4"]
    assert "also absent" not in vd.format_reading(r)


def test_empty_manifest_reads_absent(quote):
    r = read(quote, "")
    assert r["reading"] == "absent" and r["absent"] == ["s1", "s2", "s3", "s4", "s5", "s6"]


def test_choice_branch_not_taken_is_not_absent():
    assert read(CHOICE_FLOW, "a b d")["reading"] == "convergent"
    assert read(CHOICE_FLOW, "a c d")["reading"] == "convergent"
    r = read(CHOICE_FLOW, "a d")                 # the choice resolved to nothing: both branches reported
    assert r["reading"] == "absent" and r["absent"] == ["b", "c"]
    r = read(CHOICE_FLOW, "a b c d")             # both taken at an exactly-one choice: not a conformance rule; convergent
    assert r["reading"] == "convergent"


def test_loop_within_bound_is_convergent():
    assert read(LOOP_FLOW, "s1 s2 s3 s4 s5")["reading"] == "convergent"
    assert read(LOOP_FLOW, "s1 s2 s3 s2 s3 s2 s3 s4 s5")["reading"] == "convergent"   # 3 iterations = bound.max


def test_loop_exceeded_flag_is_divergent():
    r = read(LOOP_FLOW, "s1 s2 s3 s2 s3 s2 s3 s2 s3 s4 s5")
    assert r["reading"] == "divergent"
    assert r["divergent"] == ["loop-exceeded: s3 ran 4 times > bound.max 3 (on_exceed: flag)"]


def test_loop_exceeded_fail_is_failed_run():
    flow = copy.deepcopy(LOOP_FLOW)
    flow["spec"]["steps"][2]["bound"]["on_exceed"] = "fail"
    r = read(flow, "s1 s2 s3 s2 s3 s2 s3 s2 s3 s4 s5")
    assert r["reading"] == "failed-run"
    assert vd.format_reading(r) == "failed-run(loop-exceeded: s3 ran 4 times > bound.max 3 (on_exceed: fail))"


def test_loop_repeat_of_a_step_outside_the_cycle_is_divergent():
    r = read(LOOP_FLOW, "s1 s2 s3 s4 s5 s4 s5")
    assert r["reading"] == "divergent"
    assert "repeat: s4 ran 2 times without a declared loop step on its cycle" in r["divergent"]


def test_loop_back_edge_classification():
    ids, kinds, adj, forward, back, reach, by_id = vd._dag(LOOP_FLOW)
    assert back == {("s3", "s2")}
    assert forward["s3"] == ["s4"] and forward["s2"] == ["s3"]


def test_self_loop_step():
    flow = copy.deepcopy(LOOP_FLOW)
    flow["spec"]["steps"][2]["next"] = ["s3", "s4"]
    assert read(flow, "s1 s2 s3 s3 s3 s4 s5")["reading"] == "convergent"
    assert read(flow, "s1 s2 s3 s3 s3 s3 s4 s5")["reading"] == "divergent"
    assert read(flow, "s1 s2 s3 s2 s3 s4 s5")["reading"] == "divergent"   # s2 is not on the loop's cycle any more


# --- end to end through the verifier on minted runs ---------------------------

def test_end_to_end_readings_on_minted_runs(minter, capsys):
    cases = [
        (("s1", "s2", "s3", "s4", "s5", "s6"), (), "reading:  convergent"),
        (("s1", "s2", "s3", "s5", "s6"), (), "reading:  absent(declared-not-run: s4)"),
        (("s1", "s2", "s3", "s4", "web-search", "s5", "s6"), ("web-search",),
         "reading:  divergent(off-plan: [web-search] at position 5 is unbound (no subject.flow))"),
    ]
    for i, (steps, unbound, expected) in enumerate(cases):
        trace = f"{i:032x}"                                          # one run (= one trace) per case
        d, certs, run = minter.quote_run(f"run{i}", trace=trace, steps=steps, unbound=unbound)
        rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", FLOWS)
        assert rc == 0, out                                      # evidence intact in every case
        assert "RUN VERDICT: verified" in out
        assert expected in out, out
        assert out.index("RUN VERDICT") < out.index("CONFORMANCE READING")
    # the off-plan step appears bracketed in the realized line and its manifest entry has no flow_step
    assert "realized: s1 s2 s3 s4 [web-search] s5 s6" in out
    assert "flow_step" not in run["manifest"]["steps"][4]
