"""H2 — human approval attestation (spec/01 "Human approval", verification
step 1d part (b); spec/02 gate 2g and the trust bundle's approvers[]; paper
§4.6.2, §5 1d(b), §6.1): attestation type `human_approval` signed by the
approver's own key, cited by digest from a decision record (approval_ref),
supplied beside the chain under approvals/; findings `sod-violation` (B11),
`approval-payload-mismatch` (B15), `authorization-expired` (the approval's
validity window); UNCHECKED without an approvals directory; the authority's
gate 2g. An approval is an input a decision may cite, never an authorization."""
import base64
import copy
import json

import pytest
from jsonschema import Draft202012Validator

from conftest import (REPO, TRACE, POLICY_VERSION, da, dump, method, run_verifier, ND0_STEPS)

SCHEMA = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
V = Draft202012Validator(SCHEMA)
KEY = da.sha(b"idempotency-key-commitment-for-tests")
S6 = ND0_STEPS["s6"]


def errors(doc):
    return sorted(f"{e.json_path}: {e.message}" for e in V.iter_errors(doc))


def approved_run(m, name, trace=TRACE, *, approve_kw=None, step_inputs=None, authz_intended=None):
    """s4, then s6 with approval -> authorization (citing it) -> certificate -> completion."""
    d = m.run_dir(name)
    nm, i, o = ND0_STEPS["s4"]
    m.step(d, trace, "s4", "ND0", method(nm), i, o, trace_id=trace)
    nm, i, o = S6
    appr, intended = m.approve(d, i, subject={"run_id": trace}, **(approve_kw or {}))
    rec, intended = m.authorize(d, trace, "s6", i, trace_id=trace, idempotency_key=KEY, approval=appr,
                                intended=authz_intended or intended)
    si = step_inputs or i
    m.step(d, trace, "s6", "ND0", method(nm), si, o, trace_id=trace, effect=True, idempotency_key=KEY, attempt=1, intended=intended)
    m.complete(d, trace, "s6", "completed", {"delivered": True}, trace_id=trace, idempotency_key=KEY, attempt=1)
    run = m.close(d, trace)
    return d, appr, rec, run


# --- schema and trust bundle ----------------------------------------------------------------

def test_schema_human_approval(minter):
    d, appr, rec, run = approved_run(minter, "r")
    assert errors(appr) == [] and appr["kind"] == "attestation" and appr["type"] == "human_approval"
    assert "chain" not in appr                                               # not a chain member
    assert rec["decision"]["approval_ref"] == da.cert_digest(appr)
    assert (d / "approvals" / f"{rec['decision']['approval_ref'][7:]}.json").exists()
    assert appr["issuer"] == {"id": minter.approver_id, "key_id": "a-2026-10"}
    for bad in ({"type": "approval"}, {"kind": "approval"}, {"chain": {"position": 1, "prev": "genesis"}},
                {"validity": {"not_before": "2026-01-01T00:00:00Z"}}, {"intended_action": {"commitment": "x", "scheme": "raw-sha256"}},
                {"subject": {"step_id": "s6"}}, {"dec_version": "0.1"}, {"approver": "a"}):
        a = copy.deepcopy(appr); a.update(bad)
        assert errors(a) != [], bad
    a = copy.deepcopy(appr); del a["subject"]
    assert errors(a) == []                                                  # given before the run exists
    assert "#/$defs/humanApproval" in json.dumps(SCHEMA["oneOf"])
    # an approval dropped into the run directory as a chain member is not one
    dump(d / "step-approval.dec.json", appr)


def test_trust_bundle_approvers_class(minter):
    b = minter.store.trust_bundle()
    assert b["approvers"] == [{"id": minter.approver_id, "key_id": "a-2026-10", "alg": "Ed25519",
                               "public_key_pem": minter.approver.public_pem(),
                               "not_before": b["approvers"][0]["not_before"], "status": "active"}]
    assert {k["key_id"] for k in b["keys"]}.isdisjoint({a["key_id"] for a in b["approvers"]})
    with pytest.raises(SystemExit):                                          # an issuing key id can never be an approver
        minter.store.register_approver("x", minter.key_id, "PEM")
    with pytest.raises(SystemExit):
        minter.store.register_approver("x", minter.policy_key_id, "PEM")


def test_cli_register_approver(tmp_path, capsys):
    d = tmp_path / "auth"
    prov = da.MemoryKeyProvider("a-1")
    (tmp_path / "a.pem").write_text(prov.public_pem())
    assert da.main(["init", "--dir", str(d), "--issuer-id", "op.example"]) == 0
    assert da.main(["register-approver", "--dir", str(d), "--id", "approver:x", "--key-id", "a-1", "--public-key-pem", str(tmp_path / "a.pem")]) == 0
    assert da.main(["status", "--dir", str(d)]) == 0
    assert "approver approver:x key a-1 (active)" in capsys.readouterr().out
    assert da.AuthorityStore(d).trust_bundle()["approvers"][0]["key_id"] == "a-1"


# --- verifier 1d(b) ---------------------------------------------------------------------------

def test_clean_approval_cited_verifies(minter, capsys):
    d, appr, rec, run = approved_run(minter, "r")
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 0, out
    assert "cites approval" in out
    assert f"approval           s6  approver={minter.approver_id}/a-2026-10  {rec['decision']['approval_ref'][7:]}.json  valid 2026-01-01T00:00:00Z..2099-01-01T00:00:00Z" in out
    assert "(b) approval checked on 1 decision(s); method_correctness inequality (B11) UNCHECKED (no such attestations are supplied)" in out
    assert "FINDING" not in out
    # --approvals elsewhere
    import shutil
    other = minter.tmp / "elsewhere"; shutil.copytree(d / "approvals", other); shutil.rmtree(d / "approvals")
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--approvals", other)
    assert rc == 0 and "FINDING" not in out
    # no approvals directory at all: UNCHECKED, never passed
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 0 and "(b) approval UNCHECKED (1 decision(s) cite a human_approval; no approvals directory: pass --approvals)" in out


def test_sod_violation_six_ways(minter, capsys):
    d, appr, rec, run = approved_run(minter, "r")
    ref = rec["decision"]["approval_ref"][7:]
    fp = d / "approvals" / f"{ref}.json"
    original = fp.read_text()

    def check(msg):
        rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
        assert rc == 3 and out.count("  FINDING ") == 1, out
        assert "FINDING   sod-violation          step-s6.dec.json: " + msg in out, out
        return out
    # (1) directory present, approval not supplied
    fp.unlink()
    check(f"approval sha256:{ref[:12]}… cited by authorization-s6.dec.json is not supplied")
    # (2) digest mismatch (any changed byte)
    a = json.loads(original); a["issued_at"] = "2026-01-01T00:00:00Z"; dump(fp, a)
    check(f"approval {ref}.json digest sha256:")
    # (3) not a human_approval
    dump(fp, {"x": 1})
    check(f"approval {ref}.json is not a human_approval attestation")
    # (4) signed with the certificate's own issuer key (the authority's keys[] key)
    a = json.loads(original); a["issuer"] = {"id": "operator.example", "key_id": minter.key_id}
    unsigned = {k: v for k, v in a.items() if k != "signature"}
    a["signature"] = {"alg": "Ed25519", "value": base64.b64encode(minter.provider.sign(da.jcs(unsigned))).decode()}
    r = copy.deepcopy(rec); r["decision"]["approval_ref"] = da.cert_digest(a)
    # the decision record now cites the forged approval: re-chain around gate 2g
    unsigned = {k: v for k, v in r.items() if k != "signature"}
    r["signature"] = {"alg": "Ed25519", "value": base64.b64encode(minter.policy_provider.sign(da.jcs(unsigned))).decode()}
    dump(d / "approvals" / f"{da.cert_digest(a)[7:]}.json", a)
    s6 = json.loads((d / "step-s6.dec.json").read_text()); s6["chain"]["prev"] = da.cert_digest(r); minter.resign(s6)
    comp = json.loads((d / "completion-s6.dec.json").read_text()); comp["chain"]["prev"] = da.cert_digest(s6); minter.resign(comp)
    run2 = copy.deepcopy(run); run2["head"] = da.cert_digest(comp); run2["manifest"]["steps"][1]["cert_digest"] = da.cert_digest(s6); minter.resign(run2)
    for name, doc in (("authorization-s6.dec.json", r), ("step-s6.dec.json", s6), ("completion-s6.dec.json", comp), ("run.dec.json", run2)):
        dump(d / name, doc)
    check(f"approval {da.cert_digest(a)[7:]}.json is signed with issuing key {minter.key_id} (an approver key is never the key that issues the step certificate; binding B11)")
    # (5) an approver key the bundle does not list
    other = da.MemoryKeyProvider("a-unknown")
    a2 = da.sign_approval(other, "approver:unknown", a["intended_action"], "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z")
    (d / "approvals" / f"{da.cert_digest(a)[7:]}.json").unlink()
    r["decision"]["approval_ref"] = da.cert_digest(a2)
    unsigned = {k: v for k, v in r.items() if k != "signature"}
    r["signature"] = {"alg": "Ed25519", "value": base64.b64encode(minter.policy_provider.sign(da.jcs(unsigned))).decode()}
    dump(d / "approvals" / f"{da.cert_digest(a2)[7:]}.json", a2)
    s6["chain"]["prev"] = da.cert_digest(r); minter.resign(s6)
    comp["chain"]["prev"] = da.cert_digest(s6); minter.resign(comp)
    run2["head"] = da.cert_digest(comp); run2["manifest"]["steps"][1]["cert_digest"] = da.cert_digest(s6); minter.resign(run2)
    for name, doc in (("authorization-s6.dec.json", r), ("step-s6.dec.json", s6), ("completion-s6.dec.json", comp), ("run.dec.json", run2)):
        dump(d / name, doc)
    check(f"approval {da.cert_digest(a2)[7:]}.json: issuer key approver:unknown/a-unknown not in trust bundle class approvers[]")
    # (6) a single --pubkey cannot resolve approvers[]: unverifiable, never verified
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert "sod-violation" in out and "no approvers[] key material" in out


def test_approval_payload_mismatch(minter, capsys):
    # the approver approved one input; the decision (minted around 2g) and the step carry another
    nm, i, o = S6
    changed = {**i, "document_id": "doc-other"}
    d = minter.run_dir("r")
    appr, approved = minter.approve(d, i, subject={"run_id": TRACE})
    ic = da.salted_commitment(changed)
    with pytest.raises(da.PolicyError) as ei:                              # gate 2g
        minter.auth.authorize_step(TRACE, "s6", decision="allow", policy_version=POLICY_VERSION, intended_inputs=ic[0],
                                   idempotency_key=KEY, attempt=1, approval=appr)
    assert ei.value.reason == "approval-payload-mismatch"
    rec, intended = minter.authorize(d, TRACE, "s6", changed, trace_id=TRACE, idempotency_key=KEY, intended=ic)   # no approval cited
    rec["decision"]["approval_ref"] = da.cert_digest(appr)                  # ...cite it around the gate
    unsigned = {k: v for k, v in rec.items() if k != "signature"}
    rec["signature"] = {"alg": "Ed25519", "value": base64.b64encode(minter.policy_provider.sign(da.jcs(unsigned))).decode()}
    dump(d / "authorization-s6.dec.json", rec)
    minter.auth._chains[TRACE] = (2, da.cert_digest(rec), [rec])
    o2 = {"envelope": {"to": changed["customer_ref"], "document_id": "doc-other", "channel": "email"}}
    minter.step(d, TRACE, "s6", "ND0", method(nm), changed, o2, trace_id=TRACE, effect=True, idempotency_key=KEY, attempt=1, intended=intended)
    minter.complete(d, TRACE, "s6", "completed", {"delivered": True}, trace_id=TRACE, idempotency_key=KEY, attempt=1)
    minter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 3 and out.count("  FINDING ") == 1, out
    assert "FINDING   approval-payload-mismatch step-s6.dec.json: approval " in out
    assert "(binding B15: the input changed after approval)" in out


def test_approval_validity_window(minter, capsys):
    with pytest.raises(da.PolicyError) as ei:                              # gate 2g refuses an expired approval
        approved_run(minter, "x", approve_kw={"not_after": "2026-01-02T00:00:00Z"})
    assert ei.value.reason == "authorization-expired"
    # minted around the gate: the verifier reports authorization-expired on the certificate
    d, appr, rec, run = approved_run(minter, "r", trace="6" * 32)
    a = json.loads((d / "approvals" / f"{rec['decision']['approval_ref'][7:]}.json").read_text())
    a["validity"]["not_after"] = "2026-01-02T00:00:00Z"
    a = da.sign_approval(minter.approver, minter.approver_id, a["intended_action"], a["validity"]["not_before"], a["validity"]["not_after"], a.get("subject"))
    dump(d / "approvals" / f"{da.cert_digest(a)[7:]}.json", a)
    r = json.loads((d / "authorization-s6.dec.json").read_text()); r["decision"]["approval_ref"] = da.cert_digest(a)
    unsigned = {k: v for k, v in r.items() if k != "signature"}
    r["signature"] = {"alg": "Ed25519", "value": base64.b64encode(minter.policy_provider.sign(da.jcs(unsigned))).decode()}
    s6 = json.loads((d / "step-s6.dec.json").read_text()); s6["chain"]["prev"] = da.cert_digest(r); minter.resign(s6)
    comp = json.loads((d / "completion-s6.dec.json").read_text()); comp["chain"]["prev"] = da.cert_digest(s6); minter.resign(comp)
    run["head"] = da.cert_digest(comp); run["manifest"]["steps"][1]["cert_digest"] = da.cert_digest(s6); minter.resign(run)
    for name, doc in (("authorization-s6.dec.json", r), ("step-s6.dec.json", s6), ("completion-s6.dec.json", comp), ("run.dec.json", run)):
        dump(d / name, doc)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 3 and out.count("  FINDING ") == 1
    assert "FINDING   authorization-expired  step-s6.dec.json: the certificate's issued_at " in out
    assert "lies outside the approval's validity 2026-01-01T00:00:00Z..2026-01-02T00:00:00Z" in out


def test_a_deny_citing_an_approval_is_still_a_deny(minter, capsys):
    d = minter.run_dir("r")
    nm, i, o = S6
    appr, intended = minter.approve(d, i)
    rec, intended = minter.authorize(d, TRACE, "s6", i, decision="deny", reason="limits exceeded", trace_id=TRACE,
                                     idempotency_key=KEY, approval=appr, intended=intended)
    assert rec["decision"]["decision"] == "deny" and "approval_ref" in rec["decision"]
    with pytest.raises(da.PolicyError) as ei:
        minter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE, effect=True, idempotency_key=KEY, attempt=1, intended=intended)
    assert ei.value.reason == "effect-without-authorization"


# --- authority 2g ----------------------------------------------------------------------------

def test_gate_2g_refusals(minter):
    ic = da.salted_commitment({"a": 1})
    good = da.sign_approval(minter.approver, minter.approver_id, ic[0], "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z")
    rec = minter.auth.authorize_step(TRACE, "s6", decision="allow", policy_version=POLICY_VERSION, intended_inputs=ic[0],
                                     idempotency_key=KEY, approval=good)
    assert rec["decision"]["approval_ref"] == da.cert_digest(good)

    def refused(approval, reason, intended=ic[0]):
        with pytest.raises(da.PolicyError) as ei:
            minter.auth.authorize_step(TRACE, "s6", decision="allow", policy_version=POLICY_VERSION, intended_inputs=intended,
                                       idempotency_key=KEY, approval=approval)
        assert ei.value.reason == reason, ei.value
    refused(da.sign_approval(minter.provider, "operator.example", ic[0], "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"), "sod-violation")
    refused(da.sign_approval(minter.policy_provider, "policy.operator.example", ic[0], "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"), "sod-violation")
    refused(da.sign_approval(da.MemoryKeyProvider("a-other"), "approver:other", ic[0], "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"), "sod-violation")
    tampered = copy.deepcopy(good); tampered["issued_at"] = "2026-01-01T00:00:00Z"
    refused(tampered, "sod-violation")
    refused(good, "approval-payload-mismatch", intended=da.salted_commitment({"a": 2})[0])
    refused(da.sign_approval(minter.approver, minter.approver_id, ic[0], "2099-01-01T00:00:00Z", "2099-02-01T00:00:00Z"), "authorization-expired")
    refused({"kind": "attestation", "type": "other"}, "schema")
    assert [r["reason"] for r in minter.store.log_entries() if r["event"] == "refused"] == \
        ["sod-violation"] * 4 + ["approval-payload-mismatch", "authorization-expired", "schema"]
