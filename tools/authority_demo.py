#!/usr/bin/env python3
"""Authority lifecycle demo (run in CI).

Exercises spec/02-issuing-authority.md end-to-end in a temp directory:

  1. init authority; build a method registry from the committed example
     methods; point the authority at the committed flow registry
     (examples/flow-bound/flows)
  2. issue the three-step cargo run under key 1; verify via trust bundle
  3. policy gate, level rules (v0.1): ND0 with unregistered method digest is
     REFUSED; ND2 without environment.model is REFUSED
  4. policy gate, flow binding (v0.2, gate 2b-2e):
     - a flow-bound quote-issue@2.1.0 run (s6 as the effect-step triple) is
       ACCEPTED and verifies with the registry (step 1b FB1-FB4 pass; step 1d
       (a)/(d) pass; conformance reading convergent)
     - flow-not-found: unknown flow version, unknown step, step_id != flow.step
       are REFUSED with reason flow-not-found
     - method-digest (B5): s4 with a different digest is REFUSED
     - class-upgrade: s5 (declared ND2) requested as ND0 is REFUSED
     - class-downgrade: s4 (declared ND0) requested as ND2 is ACCEPTED and a
       class_downgrade note lands in the issuance log; the verifier reports
       the informational note class-downgrade, not a failure
     - an undeclared step (s3, no nd_class) is issued ND1 without any finding
     - the trust bundle is dec-trust/0.2 and carries flow_registries[]; the
       verifier resolves the registry from the bundle alone
     - (D11) closure records outcome, termination (+ terminated_at) and per-step
       via; an outcome the flow does not declare is REFUSED (outcome-undeclared)
     - (D13) ND0 with method.kind hosted is REFUSED; ND1 hosted is accepted only
       for a configuration record entered with profile hosted and evidence
       configuration_record / replay none
     - (H1) an effect step with no preceding `allow` is REFUSED
       (effect-without-authorization), so is one after a deny or one whose
       inputs differ from the allow's intended inputs; the policy-decision
       record is signed by the policy authority's key (a second key in the
       same process) and the bundle publishes it as policy_authorities[]
     - (H2) a decision citing an approval signed with an issuing key is
       REFUSED (sod-violation), so is one whose approval commits to other
       inputs (approval-payload-mismatch); an approval signed with a
       registered approver key is cited and the run verifies from the bundle
     - (H3) a step under a different task grant than the run's is REFUSED
       (grant); a spawning step's children[] reach the manifest; a cancelled
       parent verifies with --runs-dir (B14 unchecked without the flow's
       cancel_propagation_s)
     - (H4) completion evidence is chained after an effect step; attempt 2
       after an `unknown` completion is REFUSED (retry-without-reconciliation)
       until a `reconciled` completion exists; closing over a missing
       completion is REFUSED (completion-missing); the effect run verifies
       with the chain head on the completion
  5. rotate; issue a second run under key 2; both runs verify
     (retired key valid inside its window)
  6. revoke key 1; run 1 now FAILS verification, run 2 still verifies

Exit 0 only if every expectation holds. No state or keys touch the repo tree.
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dec_authority import (Authority, AuthorityStore, PolicyError,  # noqa: E402
                           salted_commitment, sha)

ROOT = pathlib.Path(__file__).resolve().parents[1]
METHODS = ROOT / "examples" / "methods"
FLOWS = ROOT / "examples" / "flow-bound" / "flows"
VERIFY = ROOT / "tools" / "verify_dec.py"
IMAGE = sha(b"example-image")
DET_ENV = {"image_digest": IMAGE, "runtime": "det-runtime/1.4"}
REPLAY = {"type": "replay_recipe", "detail": {"runtime_constraints": "det-runtime-profile-1", "replay": "bit"}}
GEN_ENV = {"image_digest": IMAGE, "runtime": "agent-runtime/2.1",
           "model": {"id": "example-lm", "version": "2026-06",
                     "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 1024}}}
ATTEST = {"type": "conformance_report",
          "detail": {"contract": "quote-document.v1", "suite_digest": sha(b"quote-document-golden-scenarios-v1"),
                     "probes": {"runs": 5, "agreement": 0.96}, "freshness": "2026-10-01"}}
FLOW = "quote-issue"
CHECKS = []


def expect(name, ok):
    CHECKS.append((name, ok))
    print(("PASS " if ok else "FAIL ") + name)


def verify(run_dir, bundle, *extra) -> tuple:
    r = subprocess.run([sys.executable, str(VERIFY), "--dir", str(run_dir),
                        "--trust-bundle", str(bundle), *map(str, extra)], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def refused(name, reason, fn):
    try:
        fn()
        expect(f"{name}: expected refusal {reason}", False)
    except PolicyError as e:
        expect(f"{name}: refused {e.reason} ({e.detail[:70]})", e.reason == reason)


def write_step(dirpath, cert, in_payload, in_salt, out_payload, out_salt):
    sid = cert["subject"]["step_id"]
    (dirpath / f"step-{sid}.dec.json").write_text(json.dumps(cert, indent=2, sort_keys=True))
    d = dirpath / "disclosure"; d.mkdir(exist_ok=True)
    (d / f"{sid}-inputs.json").write_text(json.dumps({"payload": in_payload, "salt": in_salt}))
    (d / f"{sid}-outputs.json").write_text(json.dumps({"payload": out_payload, "salt": out_salt}))


def method(name):
    base, version = name.rsplit("-", 1)
    return {"ref": f"methods/{base}", "version": version, "digest": sha((METHODS / f"{name}.json").read_bytes())}


def issue(auth, out_dir, run_id, step_id, klass, m, i, o, env, ev, **kw):
    ic, isalt = salted_commitment(i); oc, osalt = salted_commitment(o)
    c = auth.issue_step(run_id, step_id, klass, m, ic, oc, env, ev, **kw)
    write_step(out_dir, c, i, isalt, o, osalt)
    return c


def issue_cargo_run(auth: Authority, run_id: str, out_dir: pathlib.Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    i1 = {"payload_limit": 18600.0, "current_load": 14288.0}
    o1 = {"margin": i1["payload_limit"] - i1["current_load"]}
    issue(auth, out_dir, run_id, "s1", "ND0", method("cargo-load-margin-2.3.1"), i1, o1, DET_ENV, REPLAY)
    i2 = {"margin": o1["margin"], "context": "load-planning"}
    o2 = {"explanation": "This leg can accept up to 4312 kg of additional cargo; "
                         "the limit is the certified maximum payload minus the weight already loaded."}
    issue(auth, out_dir, run_id, "s2", "ND2",
          {"ref": "prompts/load-limit-explainer", "version": "1.2.0", "digest": sha(b"prompt-template-v1.2.0")},
          i2, o2, {**GEN_ENV, "model": {**GEN_ENV["model"], "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 256}}},
          {"type": "conformance_report",
           "detail": {"contract": "ops-explainer.v1", "suite_digest": sha(b"golden-scenarios-v1"),
                      "probes": {"runs": 5, "agreement": 0.97}, "freshness": "2026-07-10"}})
    i3 = {"kilograms": o1["margin"]}
    o3 = {"pounds": round(i3["kilograms"] * 2.20462, 1)}
    issue(auth, out_dir, run_id, "s3", "ND0", method("kg-to-lb-1.0.0"), i3, o3, DET_ENV, REPLAY)
    run = auth.issue_run(run_id, "ops-agent/0.9.0")
    (out_dir / "run.dec.json").write_text(json.dumps(run, indent=2, sort_keys=True))


def fl(step, version="2.1.0"):
    return {"id": FLOW, "version": version, "step": step}


def issue_quote_run(auth: Authority, trace_id: str, out_dir: pathlib.Path, s3_class="ND0", s4_class="ND0"):
    """quote-issue@2.1.0: s1-s6 bound, run_id = trace_id. s3 (undeclared) and
    s4 (declared ND0) classes are parameters so the demo can show the class
    rule; an ND1/ND2 issue of a step needs environment.model. s6 is the
    flow's declared effect step: authorization -> certificate -> completion."""
    out_dir.mkdir(parents=True, exist_ok=True)
    nd0 = lambda step, name, i, o: issue(auth, out_dir, None, None, "ND0", method(name), i, o, DET_ENV, REPLAY,  # noqa: E731
                                         flow=fl(step), trace_id=trace_id)
    nd0("s1", "request-normalize-1.0.0", {"sku": " qt-1000 ", "quantity": "3"}, {"request": {"sku": "QT-1000", "quantity": 3}})
    nd0("s2", "session-policy-1.0.0", {"session_valid": True, "role": "customer"}, {"authorized": True})
    if s3_class == "ND0":
        nd0("s3", "rate-card-price-1.0.0", {"quantity": 3, "unit_price": 149.99}, {"price": 449.97})
    else:
        issue(auth, out_dir, None, None, s3_class, method("rate-card-price-1.0.0"),
              {"quantity": 3, "unit_price": 149.99}, {"price": 449.97}, GEN_ENV,
              {"type": "selection_record", "detail": {"candidate_set_digest": sha(b"rate-cards-2026-10"),
                                                      "selection_commitment": sha(b"selection")}},
              flow=fl("s3"), trace_id=trace_id)
    if s4_class == "ND0":
        nd0("s4", "limits-check-3.1.0", {"limit": 250000, "exposure": 182500}, {"decision": "approve"})
    else:
        issue(auth, out_dir, None, None, s4_class, method("limits-check-3.1.0"),
              {"limit": 250000, "exposure": 182500}, {"decision": "approve"}, GEN_ENV, ATTEST,
              flow=fl("s4"), trace_id=trace_id, reason="det-runtime unavailable; evaluated by the agent, attested")
    issue(auth, out_dir, None, None, "ND2",
          {"ref": "prompts/quote-document", "version": "1.0.0", "digest": sha(b"prompt-template-quote-document-1.0.0")},
          {"price": 449.97, "decision": "approve", "template": "quote-document.v1"},
          {"document_id": "doc-8c21", "summary": "Quote approved within limits; valid 30 days."},
          GEN_ENV, ATTEST, flow=fl("s5"), trace_id=trace_id)
    s6_in = {"customer_ref": "cust-4471", "document_id": "doc-8c21"}
    s6_out = {"envelope": {"to": "cust-4471", "document_id": "doc-8c21", "channel": "email"}}
    key = salted_commitment(f"quote-issue:{trace_id}:s6:notify")[0]["commitment"]
    ic, isalt = salted_commitment(s6_in)
    rec = auth.authorize_step(None, None, decision="allow", policy_version=sha(b"policy-v1"), intended_inputs=ic,
                              flow=fl("s6"), trace_id=trace_id, idempotency_key=key, attempt=1)
    (out_dir / "authorization-s6.dec.json").write_text(json.dumps(rec, indent=2, sort_keys=True))
    oc, osalt = salted_commitment(s6_out)
    c6 = auth.issue_step(None, None, "ND0", method("notification-envelope-1.0.0"), ic, oc, DET_ENV, REPLAY,
                         flow=fl("s6"), trace_id=trace_id, idempotency_key=key, attempt=1)
    write_step(out_dir, c6, s6_in, isalt, s6_out, osalt)
    comp = auth.complete_step(None, None, status="completed", outputs_commitment=salted_commitment({"delivered": True})[0],
                              external_ref=salted_commitment({"message_id": "m-1"})[0]["commitment"],
                              flow=fl("s6"), trace_id=trace_id, idempotency_key=key, attempt=1)
    (out_dir / "completion-s6.dec.json").write_text(json.dumps(comp, indent=2, sort_keys=True))
    run = auth.issue_run(trace_id, "quote-agent/1.0.0", outcome="allow", termination="completed", via={})
    (out_dir / "run.dec.json").write_text(json.dumps(run, indent=2, sort_keys=True))
    return run


def _close_missing(auth, eff_dir, key):
    """A second effect step with no completion makes closure refuse (then the
    step is completed so the demo can close the run)."""
    k2 = salted_commitment("k2")[0]["commitment"]
    i7 = {"customer_ref": "c-2", "document_id": "d-2"}
    ic, isalt = salted_commitment(i7)
    a = auth.authorize_step("r-effect", "s7", decision="allow", policy_version=sha(b"policy-v1"), intended_inputs=ic,
                            idempotency_key=k2, attempt=1)
    (eff_dir / "authorization-s7.dec.json").write_text(json.dumps(a, indent=2, sort_keys=True))
    o7 = {"envelope": {"to": "c-2", "document_id": "d-2", "channel": "email"}}
    oc, osalt = salted_commitment(o7)
    c = auth.issue_step("r-effect", "s7", "ND0", method("notification-envelope-1.0.0"), ic, oc, DET_ENV, REPLAY,
                        effect=True, idempotency_key=k2, attempt=1)
    write_step(eff_dir, c, i7, isalt, o7, osalt)
    try:
        auth.issue_run("r-effect", "demo/1")
    finally:
        c = auth.complete_step("r-effect", "s7", status="completed", outputs_commitment=salted_commitment({"ok": True})[0],
                               idempotency_key=auth._members("r-effect")[-1]["subject"]["idempotency_key_commitment"], attempt=1)
        (eff_dir / "completion-s7.dec.json").write_text(json.dumps(c, indent=2, sort_keys=True))


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="dec-authority-demo-"))
    try:
        store = AuthorityStore(tmp / ".dec-authority")
        k1 = store.init("operator.example")
        p1 = store.init_policy_authority("policy.operator.example")     # H1: the policy authority's key, same process
        registry = {}
        for p in sorted(METHODS.glob("*.json")):
            registry[sha(p.read_bytes())] = {"profile": "det-runtime-profile-1", "ref": "methods/" + p.stem.rsplit("-", 1)[0]}
        import make_example as me
        for name, doc in me.CONFIGURATION_RECORDS.items():            # hosted methods: profile hosted (D13)
            registry[sha(me.jcs(doc))] = {"profile": "hosted", "ref": "methods/" + name.rsplit("-", 1)[0]}
        # the flow registry is published in the trust bundle as a repo-root-relative ref (resolved
        # relative to the bundle's directory by the verifier) — copy it beside the bundle
        shutil.copytree(FLOWS, tmp / "flows")
        store.register_flow_registry("flows.operator.example", "flows/")
        auth = Authority(store, registry, flow_registry=tmp / "flows")
        bundle = tmp / "trust-bundle.json"

        def publish():
            bundle.write_text(json.dumps(store.trust_bundle(), indent=2))

        # 1-2: issue run A (cargo, unbound) under k1, verify via bundle
        issue_cargo_run(auth, "r-demo-a", tmp / "runA")
        publish()
        expect("run A (cargo, unbound) verifies via trust bundle (key 1)", verify(tmp / "runA", bundle)[0] == 0)
        tb = json.loads(bundle.read_text())
        expect("trust bundle is dec-trust/0.2 with flow_registries[]",
               tb["format"] == "dec-trust/0.2" and tb["flow_registries"][0]["ref"] == "flows/")
        expect(f"trust bundle carries policy_authorities[] ({p1}), disjoint from keys[] ({k1})",
               tb["policy_authorities"][0]["key_id"] == p1 and tb["policy_authorities"][0]["id"] == "policy.operator.example"
               and p1 not in {k["key_id"] for k in tb["keys"]})

        # 3: level-rule refusals (unchanged from v0.1)
        refused("ND0 for unregistered method", "nd0-unregistered", lambda: auth.issue_step(
            "r-x", "s1", "ND0", {"ref": "methods/unreviewed", "version": "0.0.1", "digest": sha(b"unreviewed")},
            salted_commitment({"a": 1})[0], salted_commitment({"b": 2})[0], DET_ENV, REPLAY))
        refused("ND2 without environment.model", "model-missing", lambda: auth.issue_step(
            "r-y", "s1", "ND2", {"ref": "prompts/p", "version": "1.0.0", "digest": sha(b"p")},
            salted_commitment({"a": 1})[0], salted_commitment({"b": 2})[0],
            {"image_digest": IMAGE, "runtime": "agent-runtime/2.1"}, {"type": "conformance_report", "detail": {}}))

        # 4: flow binding — accepted issuance, verified with the registry from the bundle alone
        trace = "4bf92f3577b34da6a3ce929d0e0e4736"
        run_q = issue_quote_run(auth, trace, tmp / "runQ")
        expect("flow-bound run: run_id == trace_id, subject.flow and manifest flow_step set; s6 effect triple chained",
               run_q["subject"] == {"run_id": trace, "trace_id": trace, "flow": {"id": FLOW, "version": "2.1.0"}}
               and [m["flow_step"] for m in run_q["manifest"]["steps"]] == ["s1", "s2", "s3", "s4", "s5", "s6"]
               and run_q["head"] != run_q["manifest"]["steps"][-1]["cert_digest"])
        rc, out = verify(tmp / "runQ", bundle)
        expect("flow-bound run verifies; FB4 resolved from the bundle's flow_registries[]; reading convergent",
               rc == 0 and "registry half FB4 passed" in out and "reading:  convergent" in out)
        # D11: closure wrote outcome / termination / terminated_at / via; an undeclared outcome is refused
        expect("closure recorded outcome allow, termination completed (+ terminated_at) and via primary on every entry",
               run_q["manifest"]["outcome"] == "allow" and run_q["manifest"]["termination"] == "completed"
               and "terminated_at" in run_q["manifest"] and all(m["via"] == "primary" for m in run_q["manifest"]["steps"])
               and "manifest: outcome: allow  termination: completed" in out)
        refused("closure with outcome 'escalate' (not declared by quote-issue)", "outcome-undeclared",
                lambda: auth.issue_run(trace, "quote-agent/1.0.0", outcome="escalate"))

        # 4: flow-not-found (unknown version / unknown step / step_id disagrees with flow.step)
        args = (method("limits-check-3.1.0"), salted_commitment({"limit": 1})[0], salted_commitment({"decision": "approve"})[0],
                DET_ENV, REPLAY)
        refused("unknown flow version 9.9.9", "flow-not-found",
                lambda: auth.issue_step(None, None, "ND0", *args, flow=fl("s4", "9.9.9"), trace_id=trace))
        refused("unknown step s9", "flow-not-found",
                lambda: auth.issue_step(None, None, "ND0", *args, flow=fl("s9"), trace_id=trace))
        refused("caller step_id s3 != flow.step s4", "flow-not-found",
                lambda: auth.issue_step(None, "s3", "ND0", *args, flow=fl("s4"), trace_id=trace))
        # 4: method-digest (binding B5) — a registered det-runtime method, but not the declared one
        refused("s4 with a digest other than the declared limits-check 3.1.0", "method-digest",
                lambda: auth.issue_step(None, None, "ND0", method("rate-card-price-1.0.0"), *args[1:],
                                        flow=fl("s4"), trace_id=trace))
        # 4: class-upgrade — s5 is declared ND2; an ND0 claim is more deterministic than declared
        refused("s5 (declared ND2) requested as ND0", "class-upgrade",
                lambda: auth.issue_step(None, None, "ND0", method("rate-card-price-1.0.0"),
                                        salted_commitment({"a": 1})[0], salted_commitment({"b": 2})[0], DET_ENV, REPLAY,
                                        flow=fl("s5"), trace_id=trace))
        # 4: class-downgrade accepted with a log note; undeclared s3 issued ND1 with no finding
        trace2 = "0af7651916cd43dd8448eb211c80319c"
        before = len([e for e in store.log_entries() if e["event"] == "class_downgrade"])
        issue_quote_run(auth, trace2, tmp / "runD", s3_class="ND1", s4_class="ND2")
        notes = [e for e in store.log_entries() if e["event"] == "class_downgrade"]
        expect("s4 (declared ND0) issued ND2: class_downgrade note in the issuance log",
               len(notes) == before + 1 and notes[-1]["declared"] == "ND0" and notes[-1]["issued"] == "ND2"
               and notes[-1]["step_id"] == "s4" and notes[-1]["run_id"] == trace2 and "reason" in notes[-1])
        rc, out = verify(tmp / "runD", bundle)
        expect("downgraded run verifies; verifier reports NOTE class-downgrade for s4 and nothing for ND1 s3",
               rc == 0 and "class-downgrade" in out and "step-s4.dec.json: declared ND0, issued ND2" in out
               and "verified-attested  s3  class=ND1" in out and "FAILED" not in out)

        # 4a (H1): an effect step needs a preceding `allow` from the policy authority (gate 2f); a deny is
        #          chained as evidence and never authorizes; the record is signed with the policy key
        key = salted_commitment("quote-issue:demo:s6:notify")[0]["commitment"]
        eff_dir = tmp / "runE"; eff_dir.mkdir()
        s6_in = {"customer_ref": "c-1", "document_id": "d-1"}
        s6_out = {"envelope": {"to": "c-1", "document_id": "d-1", "channel": "email"}}
        refused("s6 (effect step) with no authorization evidence in the chain", "effect-without-authorization",
                lambda: issue(auth, eff_dir, "r-effect", "s6", "ND0", method("notification-envelope-1.0.0"), s6_in, s6_out,
                              DET_ENV, REPLAY, effect=True, idempotency_key=key, attempt=1))
        ic, isalt = salted_commitment(s6_in)
        deny = auth.authorize_step("r-deny", "s6", decision="deny", reason="policy-unavailable", policy_version=sha(b"policy-v1"),
                                   intended_inputs=ic, idempotency_key=key, attempt=1)
        expect("deny chained as evidence, signed by the policy authority key",
               deny["kind"] == "authorization" and deny["decision"]["decision"] == "deny" and deny["issuer"]["key_id"] == p1)
        refused("s6 after a deny", "effect-without-authorization",
                lambda: auth.issue_step("r-deny", "s6", "ND0", method("notification-envelope-1.0.0"), ic, salted_commitment(s6_out)[0],
                                        DET_ENV, REPLAY, effect=True, idempotency_key=key, attempt=1))
        allow = auth.authorize_step("r-effect", "s6", decision="allow", policy_version=sha(b"policy-v1"), intended_inputs=ic,
                                    idempotency_key=key, attempt=1)
        (eff_dir / "authorization-s6.dec.json").write_text(json.dumps(allow, indent=2, sort_keys=True))
        refused("s6 whose inputs differ from the allow's intended_inputs", "effect-without-authorization",
                lambda: auth.issue_step("r-effect", "s6", "ND0", method("notification-envelope-1.0.0"), salted_commitment(s6_in)[0],
                                        salted_commitment(s6_out)[0], DET_ENV, REPLAY, effect=True, idempotency_key=key, attempt=1))
        oc, osalt = salted_commitment(s6_out)
        c6 = auth.issue_step("r-effect", "s6", "ND0", method("notification-envelope-1.0.0"), ic, oc,
                             DET_ENV, REPLAY, effect=True, idempotency_key=key, attempt=1)
        write_step(eff_dir, c6, s6_in, isalt, s6_out, osalt)
        expect("s6 accepted after the matching allow (chain: authorization 1, certificate 2)",
               c6["chain"]["position"] == 2 and c6["inputs"]["commitment"] == allow["intended_inputs"]["commitment"])

        # 4a' (H2): a human_approval is an input the decision may cite — verified against approvers[] before
        #           chaining (gate 2g): the approver's own key, never an issuing key; same intended action
        from dec_authority import MemoryKeyProvider, sign_approval
        approver = MemoryKeyProvider("a-demo")
        store.register_approver("approver:demo.example", approver.key_id, approver.public_pem())
        publish()
        i8 = {"customer_ref": "c-8", "document_id": "d-8"}; ic8, isalt8 = salted_commitment(i8)
        ok_appr = sign_approval(approver, "approver:demo.example", ic8, "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z")
        refused("decision citing an approval signed with the authority's own key (B11)", "sod-violation",
                lambda: auth.authorize_step("r-appr", "s6", decision="allow", policy_version=sha(b"policy-v1"), intended_inputs=ic8,
                                            idempotency_key=key, attempt=1,
                                            approval=sign_approval(store.provider(), "operator.example", ic8,
                                                                   "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z")))
        refused("decision citing an approval for other inputs (B15)", "approval-payload-mismatch",
                lambda: auth.authorize_step("r-appr", "s6", decision="allow", policy_version=sha(b"policy-v1"),
                                            intended_inputs=salted_commitment({"x": 1})[0], idempotency_key=key, attempt=1,
                                            approval=ok_appr))
        appr_dir = tmp / "runAppr"; appr_dir.mkdir(); (appr_dir / "approvals").mkdir()
        rec_a = auth.authorize_step("r-appr", "s6", decision="allow", policy_version=sha(b"policy-v1"), intended_inputs=ic8,
                                    idempotency_key=key, attempt=1, approval=ok_appr)
        (appr_dir / "authorization-s6.dec.json").write_text(json.dumps(rec_a, indent=2, sort_keys=True))
        (appr_dir / "approvals" / f"{sha(me.jcs(ok_appr))[7:]}.json").write_text(json.dumps(ok_appr, indent=2, sort_keys=True))
        o8 = {"envelope": {"to": "c-8", "document_id": "d-8", "channel": "email"}}; oc8, osalt8 = salted_commitment(o8)
        c8 = auth.issue_step("r-appr", "s6", "ND0", method("notification-envelope-1.0.0"), ic8, oc8, DET_ENV, REPLAY,
                             effect=True, idempotency_key=key, attempt=1)
        write_step(appr_dir, c8, i8, isalt8, o8, osalt8)
        auth.complete_step("r-appr", "s6", status="completed", outputs_commitment=salted_commitment({"ok": True})[0],
                           idempotency_key=key, attempt=1)
        (appr_dir / "completion-s6.dec.json").write_text(json.dumps(auth._members("r-appr")[-1], indent=2, sort_keys=True))
        run_a = auth.issue_run("r-appr", "demo/1", outcome="allow", termination="completed")
        (appr_dir / "run.dec.json").write_text(json.dumps(run_a, indent=2, sort_keys=True))
        rc, out = verify(appr_dir, bundle)
        expect("approval-citing run verifies from the bundle (approvers[] resolved; B11, B15, window checked); no finding",
               rc == 0 and "approval           s6  approver=approver:demo.example/a-demo" in out and "FINDING" not in out
               and "(b) approval checked on 1 decision(s)" in out)
        expect("trust bundle carries approvers[] disjoint from keys[] and policy_authorities[]",
               json.loads(bundle.read_text())["approvers"][0]["key_id"] == "a-demo")

        # 4b (H4): completion evidence and attempts — complete_step chains a completion after an effect step;
        #          attempt 2 after an `unknown` completion is REFUSED until a `reconciled` completion exists
        comp = auth.complete_step("r-effect", "s6", status="unknown", outputs_commitment=salted_commitment({"error": "timeout"})[0],
                                  idempotency_key=key, attempt=1)
        (eff_dir / "completion-s6.dec.json").write_text(json.dumps(comp, indent=2, sort_keys=True))
        expect("completion evidence chained after the effect step (kind completion, position 3, status unknown)",
               comp["kind"] == "completion" and comp["chain"]["position"] == 3 and comp["status"] == "unknown")
        ic2 = salted_commitment({"a": 1})[0]
        auth.authorize_step("r-effect", "s6", decision="allow", policy_version=sha(b"policy-v1"), intended_inputs=ic2,
                            idempotency_key=key, attempt=2)
        refused("s6 attempt 2 after an unknown completion (B17)", "retry-without-reconciliation", lambda: auth.issue_step(
            "r-effect", "s6", "ND0", method("notification-envelope-1.0.0"), ic2,
            salted_commitment({"b": 2})[0], DET_ENV, REPLAY, effect=True, idempotency_key=key, attempt=2))
        rec = auth.complete_step("r-effect", "s6", status="reconciled", outputs_commitment=salted_commitment({"delivered": True})[0],
                                 external_ref=salted_commitment({"message_id": "m-1"})[0]["commitment"], idempotency_key=key, attempt=1)
        (eff_dir / "completion-s6.reconciled.dec.json").write_text(json.dumps(rec, indent=2, sort_keys=True))
        refused("closing the run with an effect step whose completion is missing", "completion-missing",
                lambda: _close_missing(auth, eff_dir, key))
        run_e = auth.issue_run("r-effect", "demo/1", outcome="allow", termination="completed")
        (eff_dir / "run.dec.json").write_text(json.dumps(run_e, indent=2, sort_keys=True))
        for name, m in (("authorization-s6.attempt-2.dec.json", auth._members("r-effect")[3]),):
            (eff_dir / name).write_text(json.dumps(m, indent=2, sort_keys=True))
        rc, out = verify(eff_dir, bundle)
        expect("effect run verifies from the bundle (authorization resolved in policy_authorities[]); chain crosses kinds; no finding",
               rc == 0 and run_e["head"] != run_e["manifest"]["steps"][-1]["cert_digest"] and "FINDING" not in out
               and "status=reconciled" in out and "decision=allow" in out)

        # 4c (D13): hosted methods — ND0 hosted REFUSED; ND1 hosted accepted only for the entered configuration record
        import make_example as me
        hosted = {"ref": "methods/dispute-classifier", "version": "1.2.0", "kind": "hosted",
                  "digest": sha(me.jcs(me.CONFIGURATION_RECORDS["dispute-classifier-1.2.0"]))}
        conf = {"type": "configuration_record", "detail": {"replay": "none", "record_digest": hosted["digest"]}}
        refused("ND0 with method.kind hosted", "hosted-method", lambda: auth.issue_step(
            "r-h", "s1", "ND0", hosted, salted_commitment({"a": 1})[0], salted_commitment({"b": 2})[0], DET_ENV, REPLAY))
        refused("ND1 hosted with a replay claim", "hosted-method", lambda: auth.issue_step(
            "r-h", "s1", "ND1", hosted, salted_commitment({"a": 1})[0], salted_commitment({"b": 2})[0], GEN_ENV,
            {"type": "configuration_record", "detail": {"replay": "bit"}}))
        ch = auth.issue_step("r-h", "s1", "ND1", hosted, salted_commitment({"a": 1})[0], salted_commitment({"b": 2})[0], GEN_ENV, conf)
        expect("ND1 hosted accepted for the entered configuration record (digest = the companion flow's)",
               ch["method"]["kind"] == "hosted" and ch["method"]["digest"] == "sha256:" + me.DISPUTE_CLASSIFIER_SHA256)

        # 4d (H3): one task grant per run (gate 2h); a spawning step's children[] reach the manifest; with
        #          --runs-dir the verifier checks a cancelled parent's children (B14)
        grant = sha(me.jcs({"task_id": "task-demo", "scope": sha(b"scope"), "expiry": "2026-12-31T23:59:59Z"}))
        child_grant = sha(me.jcs({"task_id": "task-demo.1", "scope": sha(b"narrower"), "expiry": "2026-12-31T23:59:59Z"}))
        pair = tmp / "pair"; (pair / "parent").mkdir(parents=True); (pair / "child").mkdir()
        issue(auth, pair / "parent", "r-parent", "s1", "ND0", method("request-normalize-1.0.0"),
              {"sku": " qt-1000 ", "quantity": "3"}, {"request": {"sku": "QT-1000", "quantity": 3}}, DET_ENV, REPLAY, task_grant=grant)
        refused("s2 under a different task grant than the run's (B13)", "grant",
                lambda: issue(auth, pair / "parent", "r-parent", "s2", "ND0", method("session-policy-1.0.0"),
                              {"session_valid": True, "role": "customer"}, {"authorized": True}, DET_ENV, REPLAY, task_grant=child_grant))
        c2 = issue(auth, pair / "parent", "r-parent", "s2", "ND0", method("session-policy-1.0.0"),
                   {"session_valid": True, "role": "customer"}, {"authorized": True}, DET_ENV, REPLAY, task_grant=grant,
                   children=[{"run_id": "r-child", "task_grant_commitment": child_grant}])
        run_p = auth.issue_run("r-parent", "demo/1", termination="cancelled")
        (pair / "parent" / "run.dec.json").write_text(json.dumps(run_p, indent=2, sort_keys=True))
        issue(auth, pair / "child", "r-child", "s1", "ND0", method("rate-card-price-1.0.0"),
              {"quantity": 3, "unit_price": 149.99}, {"price": 449.97}, DET_ENV, REPLAY, task_grant=child_grant)
        run_c = auth.issue_run("r-child", "lookup/0.1", termination="cancelled")
        (pair / "child" / "run.dec.json").write_text(json.dumps(run_c, indent=2, sort_keys=True))
        expect("spawning step's children[] aggregated into manifest.children[]; parent cancelled with terminated_at",
               run_p["manifest"]["children"] == c2["children"] and run_p["manifest"]["termination"] == "cancelled"
               and "terminated_at" in run_p["manifest"])
        rc, out = verify(pair / "parent", bundle, "--runs-dir", pair)
        expect("cancelled parent verifies; B13 grant agreement checked; B14 unchecked without a declaration of cancel_propagation_s",
               rc == 0 and "(c) grant agreement (B13) checked on 2 member(s)" in out
               and "cancellation propagation (B14) UNCHECKED (no declaration of cancel_propagation_s)" in out)

        # 5: rotate, issue run B under k2, both verify
        k2 = store.rotate()
        auth2 = Authority(store, registry, flow_registry=tmp / "flows")
        issue_cargo_run(auth2, "r-demo-b", tmp / "runB")
        publish()
        expect(f"run B verifies under rotated key ({k2})", verify(tmp / "runB", bundle)[0] == 0)
        expect(f"run A still verifies (retired key {k1} inside window)", verify(tmp / "runA", bundle)[0] == 0)

        # 6: revoke k1 — runs A and Q must fail, run B unaffected
        store.revoke(k1)
        publish()
        expect(f"run A FAILS after revoking {k1}", verify(tmp / "runA", bundle)[0] == 1)
        expect(f"flow-bound run Q FAILS after revoking {k1} (signature check never upgraded by the flow check)",
               verify(tmp / "runQ", bundle)[0] == 1)
        expect("run B unaffected by revocation", verify(tmp / "runB", bundle)[0] == 0)

        ok = all(v for _, v in CHECKS)
        print(("\nAUTHORITY DEMO: all checks passed" if ok else "\nAUTHORITY DEMO: FAILURES"))
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
