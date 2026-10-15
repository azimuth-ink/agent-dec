"""D14 — gate authority (paper §6.4 "Gate authority"; addendum B12). The rule
is the companion validator's R14 on declarations; agent-dec has no verifier
rule of its own. The conformance reading only notes, as a divergence reason
when a flow is supplied, that a `block` outcome was reached by an edge from a
step whose declared class is ND2/ND3 or undeclared."""
import copy

from conftest import run_verifier, vd, dfl


def entries(seq):
    return [{"step_id": s, "flow_step": s, "via": "primary"} for s in seq.split()]


def test_block_from_the_nd0_gate_carries_no_reason(degraded_flow):
    s4 = next(s for s in degraded_flow["spec"]["steps"] if s["id"] == "s4")
    assert vd.gate_authority_reason(s4, "block") is None
    assert vd.gate_authority_reason({"id": "x", "nd_class": "ND1"}, "block") is None
    assert vd.gate_authority_reason({"id": "x", "nd_class": "ND2"}, "review") is None      # only block is a gate matter
    r = vd.conformance_reading(degraded_flow, entries("s1 s2 s3 s4"), outcome="block")
    assert r["reading"] == "convergent"


def test_block_from_a_generative_or_undeclared_step_is_a_divergence_reason(degraded_flow):
    flow = copy.deepcopy(degraded_flow)
    s5 = next(s for s in flow["spec"]["steps"] if s["id"] == "s5")
    s5["on_fail"] = {"outcome": "block"}                         # the companion validator's R14 rejects this flow
    r = vd.conformance_reading(flow, entries("s1 s2 s3 s4 s5"), outcome="block")
    assert r["reading"] == "divergent"
    assert r["divergent"] == ["gate-authority: block reached from s5, whose declared class is ND2 (binding B12: only an "
                              "ND0/ND1 step may be the source of an edge whose target is block)"]
    assert r["degraded"] == ["s5 -> outcome block (on_fail)"]
    s3 = next(s for s in flow["spec"]["steps"] if s["id"] == "s3")
    s3["on_fail"] = {"outcome": "block"}
    r = vd.conformance_reading(flow, entries("s1 s2 s3"), outcome="block")
    assert r["divergent"] == ["gate-authority: block reached from s3, whose declared class is undeclared (binding B12: "
                              "only an ND0/ND1 step may be the source of an edge whose target is block)"]
    # a run that ends in block without any declared edge from its last step is read as a primary-path outcome
    r = vd.conformance_reading(degraded_flow, entries("s1 s2 s3 s4 s5 s6"), outcome="block")
    assert r["reading"] == "convergent" and r["degraded"] == []


def test_reason_is_printed_in_the_reading(dminter, degraded_registry, capsys):
    text = (degraded_registry / "quote-degrade.flow.yaml").read_text()
    (degraded_registry / "quote-degrade.flow.yaml").write_text(
        text.replace("on_fail: { to: s6, latch: true }", "on_fail: { outcome: block }"))
    d, certs, run = dminter.quote_run("g", flow_id="quote-degrade", version="1.0.0", steps=("s1", "s2", "s3", "s4", "s5"),
                                      closure={"outcome": "block", "termination": "completed", "via": {}})
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0 and "RUN VERDICT: verified" in out                 # evidence intact; the reading is apart from it
    assert "reading:  divergent(gate-authority: block reached from s5, whose declared class is ND2" in out
    assert dfl("s5")["step"] == "s5"
