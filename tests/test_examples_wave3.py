"""The regenerated example set of paper §7 (revision 2026-10-11), committed
under examples/: the running example at descriptor version 2.1.0
(byte-identical to canon §7.1 and to the paper's §4.4 block), the flow-bound
run with the s5 claims manifest and the s6 effect-step triple, the three s6
variants, the cancelled parent/child pair, the hosted run, and the negative
set — each negative failing with exactly its named finding and nothing
else. Cross-field facts between the generator, the trust bundle, the paper
and the examples."""
import hashlib
import json
import re
import sys

import pytest

from conftest import REPO, TOOLS, EXAMPLES, FLOW_BOUND, FLOWS, NEGATIVE, CANON, run_verifier, vd, da

sys.path.insert(0, str(TOOLS))
import make_example as me   # noqa: E402

CANON_SHA256 = "bcbf43158c31ab7b5ca5dde55de1fe48c81891eacc05def4f1d188a49beb148b"
PAPER = REPO / "paper" / "deterministic-execution-certificates-preprint.md"
BUNDLE = EXAMPLES / "trust-bundle.json"
VARIANTS = FLOW_BOUND / "variants"
CANCELLED = FLOW_BOUND / "cancelled"


def load(p):
    return json.loads(p.read_text())


# --- byte identities and pins ------------------------------------------------------------------

def test_running_example_is_canon_v210_everywhere():
    flow = (FLOWS / "quote-issue.flow.yaml").read_bytes()
    assert hashlib.sha256(flow).hexdigest() == CANON_SHA256 == me.FLOW_SHA256
    assert flow == CANON.read_bytes()
    assert b"version: 2.1.0\n" in flow and me.FLOW_VERSION == "2.1.0"
    # the paper's §4.4 block is the same bytes
    text = PAPER.read_text()
    start = text.index("Its canonical descriptor (version 2.1.0")
    block = re.search(r"```yaml\n(.*?)```", text[start:], re.S).group(1)
    assert block.encode() == flow


def test_every_flow_bound_certificate_binds_210_and_one_grant():
    for d in (FLOW_BOUND, VARIANTS / "s5-degraded", VARIANTS / "s6-reconciled", VARIANTS / "s6-approval", CANCELLED / "parent",
              NEGATIVE, *sorted(p for p in NEGATIVE.iterdir() if p.is_dir() and (p / "run.dec.json").exists())):
        members = [load(p) for p in d.glob("*.dec.json") if p.name != "run.dec.json"]
        run = load(d / "run.dec.json")
        assert run["subject"]["flow"] == {"id": "quote-issue", "version": "2.1.0"}, d
        grants = {m["subject"]["task_grant_commitment"] for m in members if "kind" not in m or m["kind"] == "authorization"}
        assert len(grants) == 1, d
        assert all(m["subject"].get("flow", {}).get("version") == "2.1.0" for m in members), d


def test_trust_bundle_classes():
    b = load(BUNDLE)
    assert b["format"] == "dec-trust/0.2" and b["issuer"]["id"] == "operator.example"
    assert [k["key_id"] for k in b["keys"]] and b["policy_authorities"][0]["id"] == "policy.operator.example"
    assert b["approvers"][0]["id"] == me.APPROVER_ID
    ids = [k["key_id"] for k in b["keys"]] + [k["key_id"] for k in b["policy_authorities"]] + [k["key_id"] for k in b["approvers"]]
    assert len(ids) == len(set(ids)) == 3                       # the three classes are disjoint by key id
    assert "flow_registries" not in b                           # the registry is passed explicitly in CI (the UNCHECKED case stays testable)
    assert (EXAMPLES / "issuer-pubkey.pem").read_text() == b["keys"][0]["public_key_pem"]


def test_configuration_record_and_method_artifacts():
    rec = (EXAMPLES / "methods" / "dispute-classifier-1.2.0.json").read_bytes()
    assert hashlib.sha256(rec).hexdigest() == me.DISPUTE_CLASSIFIER_SHA256
    s1 = load(EXAMPLES / "hosted" / "step-s1.dec.json")
    assert s1["method"] == {"ref": "methods/dispute-classifier", "version": "1.2.0", "kind": "hosted",
                            "digest": "sha256:" + me.DISPUTE_CLASSIFIER_SHA256}
    assert s1["evidence"]["type"] == "configuration_record" and s1["evidence"]["detail"]["replay"] == "none"
    assert hashlib.sha256((EXAMPLES / "methods" / "limits-check-3.1.0.json").read_bytes()).hexdigest() == me.LIMITS_CHECK_SHA256


# --- the flow-bound run of paper §4.4 ----------------------------------------------------------------

def test_flow_bound_run_shape_matches_paper_44():
    members = sorted((load(p) for p in FLOW_BOUND.glob("*.dec.json") if p.name != "run.dec.json"), key=lambda m: m["chain"]["position"])
    kinds = [m.get("kind", "step") for m in members]
    assert kinds == ["step"] * 5 + ["authorization", "step", "completion"]            # eight members
    s4, s5, authz, s6, comp = members[3], members[4], members[5], members[6], members[7]
    assert s4["subject"]["class"] == "ND0" and s4["method"]["digest"] == "sha256:" + me.LIMITS_CHECK_SHA256
    assert [c["kind"] for c in s5["claims"]] == ["value", "citation"]
    assert s5["claims"][0]["ref"] == {"step_id": "s4", "path": "/decision"} and s5["claims"][1]["ref"] == {"step_id": "s3"}
    assert s5["claims"][1]["commitment"] == s4 and False or s5["claims"][1]["commitment"] == members[2]["outputs"]["commitment"]
    disc = load(FLOW_BOUND / "disclosure" / "s4-outputs.json")
    assert s5["claims"][0]["commitment"] == vd.field_commitment(disc["payload"], "/decision", disc["fields"]["/decision"])
    assert authz["decision"]["decision"] == "allow" and authz["issuer"]["id"] == "policy.operator.example"
    assert authz["intended_inputs"]["commitment"] == s6["inputs"]["commitment"]
    assert s6["subject"]["attempt_id"] == 1 == comp["subject"]["attempt_id"] == authz["subject"]["attempt_id"]
    assert s6["subject"]["idempotency_key_commitment"] == comp["subject"]["idempotency_key_commitment"] == authz["subject"]["idempotency_key_commitment"]
    assert comp["status"] == "completed" and "external_ref_commitment" in comp
    run = load(FLOW_BOUND / "run.dec.json")
    assert run["manifest"]["outcome"] == "allow" and run["manifest"]["termination"] == "completed"
    assert [e["via"] for e in run["manifest"]["steps"]] == ["primary"] * 6
    assert run["head"] == da.cert_digest(comp)
    assert run["subject"]["run_id"] == run["subject"]["trace_id"]


# --- the committed set through the verifier (the CI invocations, in-process) ---------------------------

POSITIVES = [
    ([], "RUN VERDICT: verified"),
    (["--dir", EXAMPLES / "hosted"], "kind=hosted (configuration record digest validated; no replay)"),
    (["--dir", FLOW_BOUND], "registry half FB4 UNCHECKED"),
    (["--dir", FLOW_BOUND, "--flow-registry", FLOWS, "--require-convergent"], "reading:  convergent"),
    (["--dir", VARIANTS / "s5-degraded", "--flow-registry", FLOWS, "--require-convergent"], "realized: s1 s2 s3 s4 s5 ->s6"),
    (["--dir", VARIANTS / "s6-reconciled", "--flow-registry", FLOWS, "--require-convergent"], "status=reconciled"),
    (["--dir", VARIANTS / "s6-approval", "--flow-registry", FLOWS, "--require-convergent"], "(b) approval checked on 1 decision(s)"),
    (["--dir", CANCELLED / "parent", "--flow-registry", FLOWS, "--runs-dir", CANCELLED, "--require-convergent"],
     "checked against cancel_propagation_s 30 (B14)"),
    (["--dir", CANCELLED / "parent", "--flow-registry", FLOWS], "cancellation propagation (B14) UNCHECKED (no --runs-dir)"),
    (["--dir", CANCELLED / "child"], "RUN VERDICT: verified"),
]


@pytest.mark.parametrize("args,expected", POSITIVES, ids=[str(a[1].relative_to(EXAMPLES)) if len(a) > 1 else "cargo" for a, _ in POSITIVES])
def test_positive_examples_are_clean(args, expected, capsys):
    rc, out = run_verifier(capsys, *args)
    assert rc == 0, out
    assert expected in out
    assert "FINDING" not in out and "FAILED" not in out and "NOTE" not in out


NEGATIVES = [
    ("claim-commitment-mismatch", "step-s5.dec.json", []),
    ("effect-without-authorization", "step-s6.dec.json", []),
    ("sod-violation", "step-s6.dec.json", []),
    ("approval-payload-mismatch", "step-s6.dec.json", []),
    ("retry-without-reconciliation", "step-s6.attempt-2.dec.json", []),
    ("cancellation-not-propagated", "run.dec.json", ["--runs-dir", NEGATIVE / "cancellation-not-propagated"]),
]


@pytest.mark.parametrize("finding,where,extra", NEGATIVES, ids=[n for n, _, _ in NEGATIVES])
def test_each_negative_fails_with_exactly_its_named_finding(finding, where, extra, capsys):
    d = NEGATIVE / finding
    if finding == "cancellation-not-propagated":
        d = d / "parent"
    rc, out = run_verifier(capsys, "--dir", d, "--flow-registry", FLOWS, *extra)
    assert rc == 3, out                                                 # evidence verified; findings present
    lines = [l for l in out.splitlines() if l.startswith("  FINDING ")]
    assert len(lines) == 1 and f"FINDING   {finding}" in lines[0] and f" {where}: " in lines[0], out
    assert "  FAILED " not in out and "  NOTE " not in out
    assert f"RUN VERDICT: NOT CLEAN — evidence verified" in out and f"1 finding(s) from steps 1c/1d: {finding}" in out
    # every one of them verifies as evidence when its finding is left aside: the negative run is a complete run
    assert "chain intact, all signatures valid" in out


def test_v02_negative_and_the_reading_negative(capsys):
    rc, out = run_verifier(capsys, "--dir", NEGATIVE, "--flow-registry", FLOWS, "--disclosure", FLOW_BOUND / "disclosure")
    assert rc == 1
    assert [l for l in out.splitlines() if l.startswith("  FAILED ")] == \
        ["  FAILED    flow-binding-mismatch  step-s4.flow-step-s3.dec.json: (step-id) subject.step_id 's4' != subject.flow.step 's3'"]
    assert "RUN VERDICT: FAILED (1 finding(s); weakest step verdict: flow-binding-mismatch)" in out and "FINDING" not in out
    # D11's negative is a reading, not a finding: the chain is intact, --require-convergent exits 2
    rc, out = run_verifier(capsys, "--dir", NEGATIVE / "latched-reentry", "--flow-registry", FLOWS, "--require-convergent")
    assert rc == 2 and "RUN VERDICT: verified" in out and "FINDING" not in out
    assert "latched re-entry: s5 ran at position 7 after the latched on_fail edge s5 -> s6 was taken" in out
    assert "realized: s1 s2 s3 s4 s5 ->s6 s5 s6" in out


def test_each_variant_and_negative_is_its_own_complete_run():
    """Each unit's artifacts are generated by their own function: every
    directory is a complete run (verifiable alone) and the negatives of
    different units do not share chains except by forking the base run."""
    dirs = [FLOW_BOUND, VARIANTS / "s5-degraded", VARIANTS / "s6-reconciled", VARIANTS / "s6-approval", CANCELLED / "parent",
            CANCELLED / "child", EXAMPLES / "hosted", NEGATIVE, NEGATIVE / "latched-reentry", NEGATIVE / "claim-commitment-mismatch",
            NEGATIVE / "effect-without-authorization", NEGATIVE / "sod-violation", NEGATIVE / "approval-payload-mismatch",
            NEGATIVE / "retry-without-reconciliation", NEGATIVE / "cancellation-not-propagated" / "parent",
            NEGATIVE / "cancellation-not-propagated" / "child"]
    for d in dirs:
        assert (d / "run.dec.json").exists() and (d / "disclosure").is_dir(), d
        members = sorted((load(p) for p in d.glob("*.dec.json") if p.name != "run.dec.json"), key=lambda m: m["chain"]["position"])
        assert [m["chain"]["position"] for m in members] == list(range(1, len(members) + 1)), d
    approvals = sorted((VARIANTS / "s6-approval" / "approvals").glob("*.json"))
    assert len(approvals) == 1
    appr = load(approvals[0])
    assert da.cert_digest(appr) == "sha256:" + approvals[0].stem                # file name = sign-then-digest sha256
    assert appr["subject"]["task_grant_commitment"] == load(VARIANTS / "s6-approval" / "step-s6.dec.json")["subject"]["task_grant_commitment"]
    assert load(VARIANTS / "s6-approval" / "authorization-s6.dec.json")["decision"]["approval_ref"] == da.cert_digest(appr)
    # the three forged H1/H2 negatives fork the flow-bound run (same run id, s1-s5 byte-identical); the others are fresh runs
    base = load(FLOW_BOUND / "run.dec.json")["subject"]["run_id"]
    for name in ("effect-without-authorization", "sod-violation", "approval-payload-mismatch"):
        assert load(NEGATIVE / name / "run.dec.json")["subject"]["run_id"] == base
        for sid in ("s1", "s2", "s3", "s4", "s5"):
            assert (NEGATIVE / name / f"step-{sid}.dec.json").read_bytes() == (FLOW_BOUND / f"step-{sid}.dec.json").read_bytes()
    assert load(NEGATIVE / "retry-without-reconciliation" / "run.dec.json")["subject"]["run_id"] == \
        load(VARIANTS / "s6-reconciled" / "run.dec.json")["subject"]["run_id"]
    assert len({load(d / "run.dec.json")["subject"]["run_id"] for d in dirs}) == len(dirs) - 4 - 1   # 3 forks + retry fork + (none)
