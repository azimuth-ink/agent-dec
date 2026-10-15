"""Verification step 1b (spec/01 FB1-FB4; paper §5): the committed examples
in every mode, the negative example's single finding, and minted runs that
violate each rule. Findings are the per-step verdict flow-binding-mismatch
with its reason; explicit-run-id and class-downgrade are notes, not
failures; without a registry FB4 reads UNCHECKED."""
import json

from conftest import (EXAMPLES, FLOW_BOUND, FLOWS, NEGATIVE, LEGACY, TRACE, da, dump, fl, method,
                      run_verifier, ND0_STEPS)


# --- committed examples -----------------------------------------------------

def test_cargo_example_verifies_unbound(capsys):
    rc, out = run_verifier(capsys, "--dir", EXAMPLES)
    assert rc == 0
    assert "RUN VERDICT: verified" in out
    assert "unbound run; step 1b not applicable" in out
    assert "CONFORMANCE" not in out
    assert "WARNING" not in out                      # dec_version 0.2


def test_flow_bound_example_without_registry_reads_unchecked(capsys):
    rc, out = run_verifier(capsys, "--dir", FLOW_BOUND)
    assert rc == 0
    assert "internal FB1-FB3 passed; registry half FB4 UNCHECKED" in out
    assert "RUN VERDICT: verified" in out
    assert "reading:  not available — no flow registry supplied" in out
    assert "passed against" not in out


def test_flow_bound_example_with_registry(capsys):
    rc, out = run_verifier(capsys, "--dir", FLOW_BOUND, "--flow-registry", FLOWS)
    assert rc == 0
    assert "registry half FB4 passed against" in out
    assert "verified-replayed  s4  class=ND0  method=methods/limits-check@3.1.0  flow=quote-issue@2.1.0/s4" in out
    assert "verified-attested  s5  class=ND2  method=prompts/quote-document@1.0.0  flow=quote-issue@2.1.0/s5" in out
    assert "NOTE" not in out                         # run_id == trace_id; no downgrades
    # the conformance block comes AFTER the evidence verdict
    assert out.index("RUN VERDICT: verified") < out.index("CONFORMANCE READING")
    assert "reading:  convergent" in out


def test_negative_example_fails_with_exactly_flow_binding_mismatch(capsys):
    rc, out = run_verifier(capsys, "--dir", NEGATIVE, "--flow-registry", FLOWS, "--disclosure", FLOW_BOUND / "disclosure")
    assert rc == 1
    failed = [l for l in out.splitlines() if l.startswith("  FAILED ")]
    assert len(failed) == 1
    assert "flow-binding-mismatch  step-s4.flow-step-s3.dec.json: (step-id) subject.step_id 's4' != subject.flow.step 's3'" in failed[0]
    assert "RUN VERDICT: FAILED (1 finding(s); weakest step verdict: flow-binding-mismatch)" in out
    # the other five steps are intact evidence — replayed/attested as in the good run
    for sid in ("s1", "s2", "s3", "s6"):
        assert f"verified-replayed  {sid}  class=ND0" in out
    assert "verified-attested  s5  class=ND2" in out
    # conformance is reported separately: the lie makes the realized sequence s1 s2 s3 s3 s5 s6
    assert "realized: s1 s2 s3 s3 s5 s6" in out
    assert "reading:  divergent(repeat: s3 ran 2 times without a declared loop step on its cycle)" in out
    assert "also absent (declared, not run): s4" in out


def test_negative_example_is_the_s4_certificate_resigned():
    good = json.loads((FLOW_BOUND / "step-s4.dec.json").read_text())
    bad = json.loads((NEGATIVE / "step-s4.flow-step-s3.dec.json").read_text())
    assert bad["subject"]["flow"]["step"] == "s3" and bad["subject"]["step_id"] == "s4"
    for k in good:
        if k not in ("signature", "subject"):
            assert good[k] == bad[k], k
    assert {k: v for k, v in good["subject"].items() if k != "flow"} == {k: v for k, v in bad["subject"].items() if k != "flow"}
    assert good["signature"] != bad["signature"]
    for sid in ("s1", "s2", "s3"):
        assert (FLOW_BOUND / f"step-{sid}.dec.json").read_bytes() == (NEGATIVE / f"step-{sid}.dec.json").read_bytes()
    run = json.loads((NEGATIVE / "run.dec.json").read_text())
    assert run["manifest"]["steps"][3] == {**run["manifest"]["steps"][3], "step_id": "s4", "flow_step": "s3"}


def test_legacy_v01_run_verifies_with_warning(capsys):
    rc, out = run_verifier(capsys, "--dir", LEGACY)
    assert rc == 0
    assert out.count("WARNING   dec_version 0.1") == 4
    assert "verified under v0.1 rules (no flow binding)" in out
    assert "RUN VERDICT: verified — run r-58584a6dee1e, 3 steps" in out


# --- minted runs: each FB rule -----------------------------------------------

def test_fb1_step_id_mismatch_on_minted_chain(minter, capsys):
    d, certs, run = minter.quote_run("r")
    bad = json.loads((d / "step-s2.dec.json").read_text())
    bad["subject"]["flow"]["step"] = "s3"
    minter.resign(bad)
    dump(d / "step-s2.dec.json", bad)
    # the chain after s2 now breaks too (its digest changed) — FB1 fires beside chain-broken
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 1
    assert "flow-binding-mismatch  step-s2.dec.json: (step-id)" in out
    assert "chain-broken" in out


def test_fb2_explicit_run_id_is_a_note_not_a_failure(minter, capsys):
    d = minter.run_dir("x")
    name, i, o = ND0_STEPS["s4"]
    minter.step(d, "r-explicit-77", None, "ND0", method(name), i, o, flow=fl("s4"), trace_id=TRACE)
    run = minter.close(d, "r-explicit-77")
    assert run["subject"] == {"run_id": "r-explicit-77", "trace_id": TRACE, "flow": {"id": "quote-issue", "version": "2.1.0"}}
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", FLOWS)
    assert rc == 0
    assert "NOTE      explicit-run-id        step-s4.dec.json: run_id 'r-explicit-77' differs from trace_id" in out
    assert "NOTE      explicit-run-id        run.dec.json:" in out
    assert "FAILED" not in out


def test_fb3_run_certificate_must_mirror_bound_steps(minter, capsys):
    d, certs, run = minter.quote_run("r")
    # (a) manifest flow_step altered
    r = json.loads((d / "run.dec.json").read_text()); r["manifest"]["steps"][2]["flow_step"] = "s9"; minter.resign(r)
    dump(d / "run.dec.json", r)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 1 and "(run-binding) manifest entry s3 flow_step 's9' != certificate's subject.flow.step 's3'" in out
    # (b) run certificate drops subject.flow while steps carry it
    r = json.loads(json.dumps(run)); del r["subject"]["flow"]; minter.resign(r); dump(d / "run.dec.json", r)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 1 and "(run-binding) step certificates carry subject.flow but the run certificate does not" in out
    # (c) run certificate names another flow version
    r = json.loads(json.dumps(run)); r["subject"]["flow"]["version"] = "1.0.0"; minter.resign(r); dump(d / "run.dec.json", r)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 1 and "(run-binding) subject.flow quote-issue@2.1.0 != run certificate's quote-issue@1.0.0" in out
    # (d) run certificate names another trace
    r = json.loads(json.dumps(run)); r["subject"]["trace_id"] = "0" * 32; minter.resign(r); dump(d / "run.dec.json", r)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 1 and "(run-binding) subject.trace_id" in out
    # (e) a manifest entry lacks flow_step although its certificate is bound
    r = json.loads(json.dumps(run)); del r["manifest"]["steps"][0]["flow_step"]; minter.resign(r); dump(d / "run.dec.json", r)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 1 and "(run-binding) manifest entry s1 lacks flow_step but its certificate has subject.flow" in out


def test_fb4_flow_not_found(minter, capsys, tmp_path):
    d, certs, run = minter.quote_run("r")
    empty = tmp_path / "empty-registry"; empty.mkdir()
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", empty)
    assert rc == 1
    assert "(flow-not-found) flow quote-issue@2.1.0 not found in the flow registry" in out
    assert "registry half FB4 FAILED" in out
    assert "reading:  not available — the declared flow did not resolve" in out


def test_fb4_flow_not_found_when_step_missing(minter, capsys, tmp_path):
    d, certs, run = minter.quote_run("r")
    reg = tmp_path / "reg"; reg.mkdir()
    text = (FLOWS / "quote-issue.flow.yaml").read_text().replace("- id: s6\n", "- id: s7\n")
    (reg / "quote-issue.flow.yaml").write_text(text)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", reg)
    assert rc == 1
    assert "step-s6.dec.json: (flow-not-found) flow quote-issue@2.1.0 declares no step 's6'" in out


def test_fb4_method_digest_mismatch(minter, capsys, tmp_path):
    d, certs, run = minter.quote_run("r")
    reg = tmp_path / "reg"; reg.mkdir()
    text = (FLOWS / "quote-issue.flow.yaml").read_text().replace("sha256:fad9362b", "sha256:0ad9362b")
    (reg / "quote-issue.flow.yaml").write_text(text)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", reg)
    assert rc == 1
    assert "step-s4.dec.json: (method-digest) method.digest sha256:fad9362bcab1… != declared sha256:0ad9362bcab1…" in out
    assert "(binding B5)" in out


def test_fb4_declared_digest_without_nd_class_still_requires_equality(minter, capsys, tmp_path):
    d, certs, run = minter.quote_run("r")
    reg = tmp_path / "reg"; reg.mkdir()
    # declare a method digest on s3 (no nd_class) that differs from the certificate's
    text = (FLOWS / "quote-issue.flow.yaml").read_text().replace(
        "      op: price\n      kind: sync\n",
        "      op: price\n      kind: sync\n      method: { ref: methods/rate-card-price, version: 1.0.0, digest: \"sha256:" + "1" * 64 + "\" }\n")
    (reg / "quote-issue.flow.yaml").write_text(text)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", reg)
    assert rc == 1 and "step-s3.dec.json: (method-digest)" in out


def test_fb4_class_rule(minter, capsys, tmp_path):
    """s4 is declared ND0. Issue it ND2 (downgrade, accepted at issuance) and
    verify: the note class-downgrade, no failure. Then verify the same run
    against a registry declaring s4 as ND3: the ND2 certificate is now MORE
    deterministic than declared -> flow-binding-mismatch (class)."""
    d = minter.run_dir("x")
    name, i, o = ND0_STEPS["s4"]
    from conftest import GEN_ENV, ATTEST
    minter.step(d, None, None, "ND2", method(name), i, o, GEN_ENV, ATTEST, flow=fl("s4"), trace_id=TRACE,
                reason="det-runtime unavailable")
    minter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", FLOWS)
    assert rc == 0
    assert "NOTE      class-downgrade        step-s4.dec.json: declared ND0, issued ND2 (less deterministic; informational)" in out
    assert "verified-attested  s4  class=ND2" in out
    reg = tmp_path / "reg"; reg.mkdir()
    text = (FLOWS / "quote-issue.flow.yaml").read_text().replace("nd_class: ND0\n", "nd_class: ND3\n")
    (reg / "quote-issue.flow.yaml").write_text(text)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", reg)
    assert rc == 1
    assert "step-s4.dec.json: (class) issued class ND2 is more deterministic than declared ND3" in out


def test_undeclared_step_any_class_no_finding(minter, capsys):
    d = minter.run_dir("x")
    from conftest import GEN_ENV
    name, i, o = ND0_STEPS["s3"]
    minter.step(d, None, None, "ND1", method(name), i, o, GEN_ENV,
                {"type": "selection_record", "detail": {"candidate_set_digest": da.sha(b"c"), "selection_commitment": da.sha(b"s")}},
                flow=fl("s3"), trace_id=TRACE)
    minter.close(d, TRACE)
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", FLOWS)
    assert rc == 0 and "NOTE" not in out and "verified-attested  s3  class=ND1" in out


def test_flow_check_never_upgrades_a_failed_signature(minter, capsys):
    d, certs, run = minter.quote_run("r")
    other = minter.tmp / "other"; other.mkdir()
    da.AuthorityStore(other / ".dec-authority").init("other.example")
    pub = other / "pub.pem"
    pub.write_text(da.AuthorityStore(other / ".dec-authority").provider().public_pem())
    rc, out = run_verifier(capsys, "--dir", d, "--pubkey", pub, "--flow-registry", FLOWS)
    assert rc == 1
    assert "registry half FB4 passed" in out                   # the binding is fine...
    assert "weakest step verdict: signature-invalid" in out    # ...and the run is still unverified


def test_trust_bundle_registry_and_unauthenticated_note(minter, capsys, tmp_path):
    d, certs, run = minter.quote_run("r")
    import shutil
    shutil.copytree(FLOWS, tmp_path / "flows")
    minter.store.register_flow_registry("flows.operator.example", "flows/", public_key_pem="-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n")
    bundle = tmp_path / "trust-bundle.json"
    bundle.write_text(json.dumps(minter.store.trust_bundle(), indent=2))
    assert json.loads(bundle.read_text())["format"] == "dec-trust/0.2"
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", bundle)
    assert rc == 0
    assert "registry half FB4 passed against" in out and "(bundle flows.operator.example)" in out
    assert "registry content unauthenticated" in out
    assert "reading:  convergent" in out


def test_trust_bundle_v01_still_accepted(minter, capsys, tmp_path):
    d, certs, run = minter.quote_run("r")
    b = minter.store.trust_bundle(); b["format"] = "dec-trust/0.1"; b.pop("flow_registries", None)
    bundle = tmp_path / "b.json"; bundle.write_text(json.dumps(b))
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", bundle)
    assert rc == 0 and "FB4 UNCHECKED" in out


def test_require_convergent_exit_2_leaves_evidence_verdict(minter, capsys):
    d, certs, run = minter.quote_run("r", steps=("s1", "s2", "s3", "s5", "s6"))   # s4 absent
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", FLOWS)
    assert rc == 0 and "reading:  absent(declared-not-run: s4)" in out
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle, "--flow-registry", FLOWS, "--require-convergent")
    assert rc == 2
    assert "RUN VERDICT: verified" in out
    assert "--require-convergent: exit 2 (evidence verdict unchanged)" in out


def test_v01_shape_certificate_issued_by_v02_authority_is_unbound(minter, capsys):
    """spec/01 Adapters: the v0.1 call shape remains valid and yields an unbound certificate."""
    d = minter.run_dir("x")
    name, i, o = ND0_STEPS["s4"]
    c = minter.step(d, "r-1", "s4", "ND0", method(name), i, o)
    assert "flow" not in c["subject"] and "trace_id" not in c["subject"] and c["dec_version"] == "0.2"
    r = minter.close(d, "r-1")
    assert "flow" not in r["subject"] and "flow_step" not in r["manifest"]["steps"][0]
    rc, out = run_verifier(capsys, "--dir", d, "--trust-bundle", minter.bundle)
    assert rc == 0 and "step 1b not applicable" in out
