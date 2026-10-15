"""H1 — authorization evidence: the policy-decision record (spec/01
"Authorization evidence", verification step 1d part (a); spec/02 gate 2f
and the trust bundle's policy_authorities[]; paper §4.6.1, §5 1d(a), §6.1):
`kind: authorization`, signed by a policy-authority key and chained before
the effect step's certificate; findings `effect-without-authorization`,
`authorization-expired`, `authorization-stale` (B16, with the declaration's
max_decision_age_s; UNCHECKED without); the authority's gate 2f and the
reference signing arrangement (a second key held by the same process).
Nothing here describes how a decision is made."""
import copy
import json

import pytest
from jsonschema import Draft202012Validator

from conftest import (REPO, TRACE, POLICY_VERSION, dfl, da, dump, method, run_verifier, vd, ND0_STEPS, DET_ENV, REPLAY)

SCHEMA = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
V = Draft202012Validator(SCHEMA)
KEY = da.sha(b"idempotency-key-commitment-for-tests")
S6 = ND0_STEPS["s6"]


def errors(doc):
    return sorted(f"{e.json_path}: {e.message}" for e in V.iter_errors(doc))


def effect_run(m, name, trace=TRACE, *, flow=False, decision="allow", expiry=None, as_of=None, complete=True,
               intended_override=None, closure=None):
    """s4 then s6 as an effect step: authorization -> certificate -> completion."""
    d = m.run_dir(name)
    nm, i, o = ND0_STEPS["s4"]
    m.step(d, trace, "s4", "ND0", method(nm), i, o, **({"flow": dfl("s4")} if flow else {}), trace_id=trace)
    nm, i, o = S6
    kw = {"flow": dfl("s6")} if flow else {}
    rec, intended = m.authorize(d, trace, "s6", i, decision=decision, expiry=expiry, as_of=as_of, trace_id=trace,
                                idempotency_key=KEY, **kw)
    if decision == "allow":
        m.step(d, trace, "s6", "ND0", method(nm), i, o, trace_id=trace, effect=True, idempotency_key=KEY, attempt=1,
               intended=intended_override or intended, **kw)
        if complete:
            m.complete(d, trace, "s6", "completed", {"delivered": True}, external_ref={"message_id": "m-1"},
                       trace_id=trace, idempotency_key=KEY, attempt=1, **kw)
    run = m.close(d, trace, **(closure or {}))
    return d, rec, run


# --- schema and trust bundle ----------------------------------------------------------------

def test_schema_authorization_evidence(minter):
    d, rec, run = effect_run(minter, "r")
    assert rec["kind"] == "authorization" and errors(rec) == []
    assert set(rec["decision"]) == {"decision_id", "decision", "policy_version", "as_of"}
    assert rec["decision"]["decision"] == "allow" and rec["decision"]["policy_version"] == POLICY_VERSION
    assert rec["issuer"] == {"id": "policy.operator.example", "key_id": minter.policy_key_id}
    assert rec["chain"]["position"] == 2 and rec["subject"]["idempotency_key_commitment"] == KEY
    s6 = json.loads((d / "step-s6.dec.json").read_text())
    assert s6["inputs"]["commitment"] == rec["intended_inputs"]["commitment"]      # same scheme and salt
    assert s6["chain"]["prev"] == da.cert_digest(rec)
    full = copy.deepcopy(rec)
    full["decision"].update({"reason": "within limits", "limits": da.sha(b"limits"), "expiry": "2026-10-15T00:00:00Z",
                             "approval_ref": da.sha(b"approval")})
    assert errors(full) == []
    for bad in ({"decision": {**rec["decision"], "decision": "maybe"}},
                {"decision": {**rec["decision"], "limits": {"max": 1}}},             # limits is an opaque commitment
                {"decision": {k: v for k, v in rec["decision"].items() if k != "as_of"}},
                {"decision": {k: v for k, v in rec["decision"].items() if k != "policy_version"}},
                {"decision": {**rec["decision"], "how": "rbac"}},
                {"dec_version": "0.1"}, {"kind": "authorisation"}, {"intended_inputs": {"commitment": "x", "scheme": "raw-sha256"}},
                {"subject": {**rec["subject"], "class": "ND0"}}):
        r = copy.deepcopy(rec); r.update(bad)
        assert errors(r) != [], bad
    assert "#/$defs/authorizationEvidence" in json.dumps(SCHEMA["oneOf"])


def test_trust_bundle_policy_authorities_class(minter, tmp_path, capsys):
    b = minter.store.trust_bundle()
    assert b["format"] == "dec-trust/0.2"
    assert [k["key_id"] for k in b["keys"]] == [minter.key_id]
    assert b["policy_authorities"] == [{"id": "policy.operator.example", "key_id": minter.policy_key_id, "alg": "Ed25519",
                                        "public_key_pem": minter.policy_provider.public_pem(),
                                        "not_before": b["policy_authorities"][0]["not_before"], "status": "active"}]
    assert minter.policy_key_id.startswith("p-") and minter.policy_key_id != minter.key_id
    # a bundle without the class is still dec-trust/0.2: an authorization is then unverifiable, never verified
    d, rec, run = effect_run(minter, "r")
    stripped = copy.deepcopy(b); del stripped["policy_authorities"]
    bp = tmp_path / "stripped.json"; bp.write_text(json.dumps(stripped))
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", bp)
    assert rc == 1
    assert "signature-invalid      authorization-s6.dec.json: issuer key policy.operator.example/" in out
    assert "not in trust bundle class policy_authorities[]" in out
    assert "FINDING   effect-without-authorization step-s6.dec.json: the allow for s6 (authorization-s6.dec.json) did not verify" in out
    # a single --pubkey resolves keys[] only
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", minter.pubkey)
    assert rc == 1 and "no policy_authorities[] key material (a single --pubkey resolves keys[] only; pass --trust-bundle)" in out
    # the policy key is never accepted for a step certificate (classes are disjoint by key id)
    s6 = json.loads((d / "step-s6.dec.json").read_text())
    s6["issuer"] = {"id": "policy.operator.example", "key_id": minter.policy_key_id}
    unsigned = {k: v for k, v in s6.items() if k != "signature"}
    import base64
    s6["signature"] = {"alg": "Ed25519", "value": base64.b64encode(minter.policy_provider.sign(da.jcs(unsigned))).decode()}
    dump(d / "step-s6.dec.json", s6)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 1 and "signature-invalid      step-s6.dec.json: issuer key policy.operator.example/" in out


def test_cli_init_policy_authority_and_status(tmp_path, capsys):
    d = tmp_path / "auth"
    assert da.main(["init", "--dir", str(d), "--issuer-id", "op.example"]) == 0
    assert da.main(["init-policy-authority", "--dir", str(d), "--issuer-id", "policy.op.example"]) == 0
    assert da.main(["status", "--dir", str(d)]) == 0
    out = capsys.readouterr().out
    assert "policy authority policy.op.example; active p-" in out
    assert da.main(["trust-bundle", "--dir", str(d), "--out", str(tmp_path / "tb.json")]) == 0
    tb = json.loads((tmp_path / "tb.json").read_text())
    assert tb["policy_authorities"][0]["id"] == "policy.op.example"
    assert not [p for p in d.glob("*.key") if (p.stat().st_mode & 0o077)]        # private keys stay 0600


# --- verifier 1d(a) ---------------------------------------------------------------------------

def test_clean_triple_verifies_and_is_listed(minter, capsys):
    d, rec, run = effect_run(minter, "r")
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 0, out
    assert "authorization      s6  decision=allow  attempt=1  authorization-s6.dec.json  policy_version=sha256:" in out
    assert "(a) authorization checked on 1 effect step(s); freshness (B16) UNCHECKED (no declaration of max_decision_age_s)" in out
    assert "FINDING" not in out and "RUN VERDICT: verified" in out
    assert run["head"] != run["manifest"]["steps"][-1]["cert_digest"]        # head = the completion, last of any kind
    # the default key material beside the run directory is the trust bundle: no flag needed
    rc, out = run_verifier(capsys, "--dir", d)
    assert rc == 0 and f"keys: {minter.bundle}" in out


def test_effect_without_authorization_four_ways(minter, capsys):
    # (1) no authorization at all (minted around gate 2f)
    d = minter.run_dir("none")
    nm, i, o = S6
    with pytest.raises(da.PolicyError) as ei:
        minter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE, effect=True, idempotency_key=KEY, attempt=1)
    assert ei.value.reason == "effect-without-authorization"
    c = minter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE)        # issued as an ordinary step...
    c["subject"].update({"idempotency_key_commitment": KEY, "attempt_id": 1})      # ...then marked effect around the gate
    minter.resign(c); dump(d / "step-s6.dec.json", c)
    minter.auth._chains[TRACE] = (2, da.cert_digest(c), [c])
    minter.complete(d, TRACE, "s6", "completed", {"ok": 1}, trace_id=TRACE, idempotency_key=KEY, attempt=1)
    minter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 3 and out.count("  FINDING ") == 1
    assert "FINDING   effect-without-authorization step-s6.dec.json: effect step s6 attempt 1 is not preceded by authorization evidence for the same key and attempt (binding B10)" in out
    # (2) a deny followed by a certificate
    d2 = minter.run_dir("deny")
    trace2 = "1" * 32
    rec, intended = minter.authorize(d2, trace2, "s6", i, decision="deny", reason="policy-unavailable", trace_id=trace2, idempotency_key=KEY)
    with pytest.raises(da.PolicyError) as ei:
        minter.step(d2, trace2, "s6", "ND0", method(nm), i, o, trace_id=trace2, effect=True, idempotency_key=KEY, attempt=1, intended=intended)
    assert ei.value.reason == "effect-without-authorization" and "deny" in ei.value.detail
    c = copy.deepcopy(c); c["subject"]["run_id"] = trace2; c["subject"]["trace_id"] = trace2; c["inputs"] = intended[0]
    c["chain"] = {"position": 2, "prev": da.cert_digest(rec)}
    minter.resign(c); dump(d2 / "step-s6.dec.json", c)
    dump(d2 / "disclosure" / "s6-inputs.json", {"payload": i, "salt": intended[1]})
    minter.auth._chains[trace2] = (3, da.cert_digest(c), [rec, c])
    minter.complete(d2, trace2, "s6", "completed", {"ok": 1}, trace_id=trace2, idempotency_key=KEY, attempt=1)
    minter.close(d2, trace2)
    rc, out = run_verifier(capsys, "--dir", d2, "--trust-bundle", minter.bundle)
    assert rc == 3 and out.count("  FINDING ") == 1
    assert "FINDING   effect-without-authorization step-s6.dec.json: the nearest preceding decision for s6 (authorization-s6.dec.json) is deny, reason 'policy-unavailable'; a certificate followed it" in out
    assert "authorization      s6  decision=deny" in out                              # the deny is evidence, listed
    # (3) an allow for different intended inputs (the action changed after the decision)
    d3 = minter.run_dir("changed")
    trace3 = "2" * 32
    rec, intended = minter.authorize(d3, trace3, "s6", {"customer_ref": "someone-else"}, trace_id=trace3, idempotency_key=KEY)
    with pytest.raises(da.PolicyError) as ei:
        minter.step(d3, trace3, "s6", "ND0", method(nm), i, o, trace_id=trace3, effect=True, idempotency_key=KEY, attempt=1)
    assert ei.value.reason == "effect-without-authorization" and "changed after the decision" in ei.value.detail
    # (4) an allow for another attempt / key does not count
    d4 = minter.run_dir("otherkey")
    trace4 = "3" * 32
    minter.authorize(d4, trace4, "s6", i, trace_id=trace4, idempotency_key=da.sha(b"another-key"))
    with pytest.raises(da.PolicyError) as ei:
        minter.step(d4, trace4, "s6", "ND0", method(nm), i, o, trace_id=trace4, effect=True, idempotency_key=KEY, attempt=1)
    assert ei.value.reason == "effect-without-authorization"


def test_authorization_expired(minter, capsys):
    d, rec, run = effect_run(minter, "r", expiry="2026-10-01T00:00:00Z")      # the decision expired before the step
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 3 and out.count("  FINDING ") == 1
    assert "FINDING   authorization-expired  step-s6.dec.json: the decision's expiry 2026-10-01T00:00:00Z is before the certificate's issued_at" in out
    d2, rec, run = effect_run(minter, "r2", trace="4" * 32, expiry="2099-01-01T00:00:00Z")
    rc, out = run_verifier(capsys, "--dir", d2, "--trust-bundle", minter.bundle)
    assert rc == 0 and "FINDING" not in out


def test_authorization_stale_with_the_declaration_and_unchecked_without(dminter, degraded_registry, capsys):
    old = "2026-10-01T00:00:00Z"                                  # as_of far older than issued_at - 300 s
    d, rec, run = effect_run(dminter, "r", flow=True, as_of=old)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 3 and out.count("  FINDING ") == 1
    assert "FINDING   authorization-stale    step-s6.dec.json: the decision's as_of 2026-10-01T00:00:00Z is older than issued_at" in out
    assert "minus the declared max_decision_age_s 300 (binding B16)" in out
    assert "freshness (B16) checked against max_decision_age_s 300" in out
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", dminter.bundle)          # no declaration
    assert rc == 0 and "freshness (B16) UNCHECKED (no declaration of max_decision_age_s)" in out and "FINDING" not in out
    d2, rec, run = effect_run(dminter, "fresh", trace="5" * 32, flow=True)              # as_of = now: within the age
    rc, out = run_verifier(capsys, "--dir", d2, "--trust-bundle", dminter.bundle, "--flow-registry", degraded_registry)
    assert rc == 0 and "FINDING" not in out


def test_parse_ts_is_python_310_safe():
    from datetime import timezone
    for ts in ("2026-10-14T12:00:00Z", "2026-10-14T12:00:00.5Z", "2026-10-14T12:00:00.1234567Z", "2026-10-14T12:00:00+02:00"):
        t = vd.parse_ts(ts)
        assert t.tzinfo is not None
    assert vd.parse_ts("2026-10-14T12:00:00Z") == vd.parse_ts("2026-10-14T14:00:00+02:00")
    assert vd.parse_ts("2026-10-14T12:00:00Z").astimezone(timezone.utc).hour == 12


# --- authority 2f and the signing arrangement -------------------------------------------------

def test_authorize_step_record_and_gate_2f(minter):
    ic = da.salted_commitment({"a": 1})[0]
    rec = minter.auth.authorize_step(TRACE, "s6", decision="allow", policy_version=POLICY_VERSION, intended_inputs=ic,
                                     idempotency_key=KEY, attempt=1, reason="within limits", limits=da.sha(b"l"),
                                     expiry="2099-01-01T00:00:00Z", decision_id="d-42")
    assert rec["decision"]["decision_id"] == "d-42" and rec["decision"]["reason"] == "within limits"
    assert rec["issuer"]["key_id"] == minter.policy_key_id and rec["chain"] == {"position": 1, "prev": "genesis"}
    log = [e for e in minter.store.log_entries() if e["event"] == "authorized"][-1]
    assert log["decision"] == "allow" and log["decision_id"] == "d-42" and log["attempt_id"] == 1
    with pytest.raises(da.PolicyError) as ei:
        minter.auth.authorize_step(TRACE, "s6", decision="permit", policy_version=POLICY_VERSION, intended_inputs=ic, idempotency_key=KEY)
    assert ei.value.reason == "schema"
    with pytest.raises(da.PolicyError) as ei:
        minter.auth.authorize_step(TRACE, None, decision="allow", policy_version=POLICY_VERSION, intended_inputs=ic)
    assert ei.value.reason == "schema"
    # an explicit second key provider stands in for the policy authority (a separated deployment forwards for signature)
    other = da.AuthorityStore(minter.tmp / "other"); other.init("x.example"); other.init_policy_authority("policy.x.example")
    auth2 = da.Authority(minter.store, minter.auth.registry, policy_provider=other.policy_provider(), policy_issuer_id="policy.x.example")
    rec2 = auth2.authorize_step("r-2", "s6", decision="allow", policy_version=POLICY_VERSION, intended_inputs=ic, idempotency_key=KEY)
    assert rec2["issuer"]["id"] == "policy.x.example" and rec2["issuer"]["key_id"] == other.policy_provider().key_id
    # a store without a policy authority cannot authorize
    bare = da.AuthorityStore(minter.tmp / "bare"); bare.init("bare.example")
    with pytest.raises(SystemExit):
        da.Authority(bare, {}).authorize_step("r", "s6", decision="allow", policy_version=POLICY_VERSION, intended_inputs=ic)


def test_effect_step_without_key_matches_by_step_id(minter, capsys):
    d = minter.run_dir("r")
    nm, i, o = S6
    rec, intended = minter.authorize(d, TRACE, "s6", i, trace_id=TRACE)              # no idempotency key at all
    assert "idempotency_key_commitment" not in rec["subject"] and "attempt_id" not in rec["subject"]
    c = minter.step(d, TRACE, "s6", "ND0", method(nm), i, o, trace_id=TRACE, effect=True, intended=intended)
    assert "idempotency_key_commitment" not in c["subject"]
    minter.complete(d, TRACE, "s6", "completed", {"ok": 1}, trace_id=TRACE)
    minter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 0 and "FINDING" not in out and "(a) authorization checked on 1 effect step(s)" in out
    assert DET_ENV and REPLAY
