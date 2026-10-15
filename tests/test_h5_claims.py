"""H5 — claims manifest and reference integrity (spec/01 "Claims manifest",
verification step 1c; spec/02 gate 2k; paper §4.5, §5 1c): `claims[]` on
step certificates and attestations, findings `claim-unreferenced`,
`claim-order`, `claim-commitment-mismatch`, path-level claims checked only
when the referenced field is disclosed (`fields: {<pointer>: <salt>}` in the
outputs disclosure file) and UNCHECKED otherwise; the authority copies
claims verbatim after schema validation. D16 (erasure): deleting a
disclosure file leaves the chain verifiable with the field unchecked."""
import copy
import json

import pytest
from jsonschema import Draft202012Validator

from conftest import (REPO, TRACE, da, dump, method, run_verifier, vd, ND0_STEPS, GEN_ENV, ATTEST)

SCHEMA = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
V = Draft202012Validator(SCHEMA)
S5_METHOD = {"ref": "prompts/quote-document", "version": "1.0.0", "digest": da.sha(b"qd")}


def errors(doc):
    return sorted(f"{e.json_path}: {e.message}" for e in V.iter_errors(doc))


def disclose_field(d, sid, path):
    fp = d / "disclosure" / f"{sid}-outputs.json"
    doc = json.loads(fp.read_text())
    salt = "ab" * 16
    doc.setdefault("fields", {})[path] = salt
    dump(fp, doc)
    return vd.field_commitment(doc["payload"], path, salt)


def run_with_claims(m, name, claims, trace=TRACE, *, steps=("s1", "s2", "s3", "s4"), disclose=("s4", "/decision")):
    """s1..s4 (ND0), then s5 (ND2) carrying `claims` (a callable gets the
    minter dir and the certs so it can compute commitments)."""
    d = m.run_dir(name)
    certs = {}
    for sid in steps:
        nm, i, o = ND0_STEPS[sid]
        certs[sid] = m.step(d, trace, sid, "ND0", method(nm), i, o, trace_id=trace)
    field = disclose_field(d, *disclose) if disclose else None
    if callable(claims):
        claims = claims(certs, field)
    c5 = m.step(d, trace, "s5", "ND2", S5_METHOD, {"t": 1}, {"document_id": "doc-1", "decision_text": "approved"},
                GEN_ENV, ATTEST, trace_id=trace, claims=claims)
    m.close(d, trace)
    return d, certs, c5


def good_claims(certs, field):
    return [{"kind": "value", "ref": {"step_id": "s4", "path": "/decision"}, "commitment": field},
            {"kind": "citation", "ref": {"step_id": "s3"}, "commitment": certs["s3"]["outputs"]["commitment"]}]


# --- schema ---------------------------------------------------------------------------

def test_schema_claims(minter):
    d, certs, c5 = run_with_claims(minter, "r", good_claims)
    assert errors(c5) == [] and len(c5["claims"]) == 2
    for bad in ([{"kind": "guess", "ref": {"step_id": "s4"}, "commitment": da.sha(b"x")}],
                [{"kind": "value", "ref": {"step_id": "S4"}, "commitment": da.sha(b"x")}],
                [{"kind": "value", "ref": {"step_id": "s4", "path": "decision"}, "commitment": da.sha(b"x")}],
                [{"kind": "value", "ref": {"step_id": "s4", "path": ""}, "commitment": da.sha(b"x")}],
                [{"kind": "value", "ref": {"step_id": "s4"}, "commitment": "x"}],
                [{"kind": "value", "ref": {"step_id": "s4"}}],
                [{"kind": "value", "ref": {"step_id": "s4"}, "commitment": da.sha(b"x"), "truth": True}],
                "not-a-list"):
        c = copy.deepcopy(c5); c["claims"] = bad
        assert errors(c) != [], bad
    c = copy.deepcopy(c5); c["claims"] = []
    assert errors(c) == []                                                   # empty = claims-complete with nothing to check
    c = copy.deepcopy(c5); c["claims"][0]["rendered"] = da.sha(b"rendered")
    assert errors(c) == []
    c = copy.deepcopy(c5); c["claims"][0]["ref"]["path"] = "/a~1b/0/~0"
    assert errors(c) == []
    c = copy.deepcopy(c5); c["dec_version"] = "0.1"; del c["subject"]["trace_id"]
    assert errors(c) != []                                                    # no claims on a v0.1 certificate
    del c["claims"]
    assert errors(c) == []


# --- verifier 1c ------------------------------------------------------------------------

def test_claims_verify_and_the_summary_line(minter, capsys):
    d, certs, c5 = run_with_claims(minter, "r", good_claims)
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert rc == 0, out
    assert "claims (step 1c): 2 claim(s) on 1 certificate(s): 2 checked, 0 UNCHECKED (path-level without disclosure), 0 finding(s)" in out
    assert "FINDING" not in out and "NOTE" not in out
    d2, certs2, _ = run_with_claims(minter, "e", lambda certs, field: [], trace="0" * 32)
    rc, out = run_verifier(capsys, "--dir", d2, "--pubkey", minter.pubkey)
    assert rc == 0 and "claims (step 1c): 0 claim(s) on 1 certificate(s): 0 checked" in out
    d3 = minter.run_dir("n")
    nm, i, o = ND0_STEPS["s4"]
    minter.step(d3, "r-n", "s4", "ND0", method(nm), i, o); minter.close(d3, "r-n")
    rc, out = run_verifier(capsys, "--dir", d3, "--pubkey", minter.pubkey)
    assert rc == 0 and "claims (step 1c): no claims[] on any certificate (step 1c not applicable)" in out


def test_claim_unreferenced(minter, capsys):
    d, certs, c5 = run_with_claims(minter, "r", lambda certs, field: [
        {"kind": "citation", "ref": {"step_id": "s9"}, "commitment": da.sha(b"x")}])
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert rc == 3 and out.count("  FINDING ") == 1
    assert "FINDING   claim-unreferenced     step-s5.dec.json: claim 1 (citation on s9): no step certificate or attestation for 's9'" in out


def test_claim_order(minter, capsys):
    # s5 claims s6, which runs after it
    d = minter.run_dir("r")
    for sid in ("s1", "s2", "s3", "s4"):
        nm, i, o = ND0_STEPS[sid]
        minter.step(d, TRACE, sid, "ND0", method(nm), i, o, trace_id=TRACE)
    minter.step(d, TRACE, "s5", "ND2", S5_METHOD, {"t": 1}, {"x": 1}, GEN_ENV, ATTEST, trace_id=TRACE,
                claims=[{"kind": "citation", "ref": {"step_id": "s6"}, "commitment": da.sha(b"x")}])
    nm, i, o = ND0_STEPS["s6"]
    minter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE)
    minter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert rc == 3 and out.count("  FINDING ") == 1
    assert "FINDING   claim-order            step-s5.dec.json: claim 1 (citation on s6): 's6' (position 6) does not precede the claiming step (position 5)" in out


def test_claim_commitment_mismatch_whole_output_and_field(minter, capsys):
    d, certs, c5 = run_with_claims(minter, "r", lambda certs, field: [
        {"kind": "citation", "ref": {"step_id": "s3"}, "commitment": da.sha(b"not-s3")},
        {"kind": "value", "ref": {"step_id": "s4", "path": "/decision"}, "commitment": da.sha(b"not-the-field")},
        {"kind": "value", "ref": {"step_id": "s4", "path": "/verdict"}, "commitment": da.sha(b"no-such-field")}])
    # the third path is not in `fields`: unchecked; add its salt so it is checked and fails to resolve
    fp = d / "disclosure" / "s4-outputs.json"; doc = json.loads(fp.read_text()); doc["fields"]["/verdict"] = "cd" * 16; dump(fp, doc)
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert rc == 3 and out.count("  FINDING ") == 3
    assert "claim-commitment-mismatch step-s5.dec.json: claim 1 (citation on s3): commitment sha256:" in out
    assert "!= the referenced certificate's outputs.commitment" in out
    assert "claim 2 (value on s4/decision): commitment sha256:" in out and "!= the disclosed field's commitment" in out
    assert "claim 3 (value on s4/verdict): /verdict does not resolve in the disclosed output" in out
    assert "3 checked, 0 UNCHECKED" in out and "3 finding(s)" in out


def test_path_level_claim_without_disclosure_is_unchecked_never_passed(minter, capsys, tmp_path):
    d, certs, c5 = run_with_claims(minter, "r", good_claims)
    # (a) the field's salt is not in the disclosure file
    fp = d / "disclosure" / "s4-outputs.json"; doc = json.loads(fp.read_text()); del doc["fields"]; dump(fp, doc)
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert rc == 0 and "1 checked, 1 UNCHECKED (path-level without disclosure), 0 finding(s)" in out
    assert "NOTE      claim-unchecked        step-s5.dec.json: claim 1 (value on s4/decision): path-level claim; the field is not disclosed (no salt for /decision)" in out
    # (b) no disclosure directory at all: the citation (whole output) is still checked; the field is not
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey, "--disclosure", tmp_path / "none")
    assert rc == 0 and "1 checked, 1 UNCHECKED" in out


def test_erasure_leaves_the_chain_verifiable_with_the_field_unchecked(minter, capsys):
    """D16: erasing a payload and its salt is an operation on the disclosure
    store; the certificate and the chain verify unchanged, the commitment
    can no longer be opened, the path-level claim on it is unchecked."""
    d, certs, c5 = run_with_claims(minter, "r", good_claims)
    (d / "disclosure" / "s4-outputs.json").unlink()
    (d / "disclosure" / "s4-inputs.json").unlink()
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert rc == 0 and "RUN VERDICT: verified" in out
    assert "verified-attested  s4  class=ND0" in out                       # no longer replayable: nothing to open
    assert "1 checked, 1 UNCHECKED" in out and "FINDING" not in out


def test_evidence_artifacts_are_not_claim_targets_and_nearest_preceding_wins(dminter, capsys):
    from conftest import dfl
    KEY = da.sha(b"k")
    d = dminter.run_dir("r")
    nm, i, o = ND0_STEPS["s6"]
    _, intended = dminter.authorize(d, TRACE, "s6", i, trace_id=TRACE, idempotency_key=KEY)
    dminter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE, effect=True, idempotency_key=KEY, attempt=1, intended=intended)
    dminter.complete(d, TRACE, "s6", "failed", {"e": 1}, trace_id=TRACE, idempotency_key=KEY, attempt=1)
    _, intended = dminter.authorize(d, TRACE, "s6", i, attempt=2, trace_id=TRACE, idempotency_key=KEY)
    c2 = dminter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE, effect=True, idempotency_key=KEY, attempt=2, intended=intended)
    dminter.complete(d, TRACE, "s6", "completed", {"e": 0}, trace_id=TRACE, idempotency_key=KEY, attempt=2)
    # a claim naming the completion's step id resolves to the nearest preceding step certificate (attempt 2)
    dminter.step(d, TRACE, "s7", "ND2", S5_METHOD, {"t": 1}, {"x": 1}, GEN_ENV, ATTEST, trace_id=TRACE,
                 claims=[{"kind": "citation", "ref": {"step_id": "s6"}, "commitment": c2["outputs"]["commitment"]}])
    dminter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)
    assert rc == 0 and "1 checked, 0 UNCHECKED" in out and "FINDING" not in out
    assert dfl("s6")["id"] == "quote-degrade"


# --- authority 2k -------------------------------------------------------------------------

def test_gate_2k_copies_claims_verbatim_after_schema_validation(minter):
    claims = [{"kind": "value", "ref": {"step_id": "s4", "path": "/decision"}, "commitment": da.sha(b"anything")},
              {"kind": "citation", "ref": {"step_id": "nope"}, "commitment": da.sha(b"x"), "rendered": da.sha(b"r")}]
    c = minter.auth.issue_step("r", "s5", "ND2", S5_METHOD, da.salted_commitment({})[0], da.salted_commitment({})[0],
                               GEN_ENV, ATTEST, claims=claims)
    assert c["claims"] == claims and c["claims"] is not claims             # verbatim, no reference check, a copy
    with pytest.raises(da.PolicyError) as ei:
        minter.auth.issue_step("r", "s5", "ND2", S5_METHOD, da.salted_commitment({})[0], da.salted_commitment({})[0],
                               GEN_ENV, ATTEST, claims=[{"kind": "value", "ref": {"step_id": "s4"}}])
    assert ei.value.reason == "schema" and "claims" in ei.value.detail
    c = minter.auth.issue_step("r", "s6", "ND2", S5_METHOD, da.salted_commitment({})[0], da.salted_commitment({})[0],
                               GEN_ENV, ATTEST)
    assert "claims" not in c
