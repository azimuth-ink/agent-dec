#!/usr/bin/env python3
"""Execute the running example quote-issue@2.1.0 with the FlowRunner and
leave a verifiable run behind (S4 unit R4).

    python3 examples/runtime/run_quote_issue.py               # -> examples/runtime/quote-issue/
    python3 examples/runtime/run_quote_issue.py --degraded    # -> examples/runtime/quote-issue-degraded/
    python3 tools/verify_dec.py --dir examples/runtime/quote-issue \\
        --flow-registry examples/flow-bound/flows --methods examples/methods --require-convergent

The output directory is regenerated on every run with three fresh
ephemeral keys (the issuing authority's, the policy authority's; no
approver here) that are then discarded, exactly as tools/make_example.py
does — so the committed artifact is this script, never its output (the
signed example set of paper §7 stays the one make_example.py produces).
Never edit a generated .dec.json by hand.

The step callables are stand-ins: s1-s4 and s6 compute exactly what the
registered calc.v0 method artifacts compute (so the verifier replays
them); s5 is a stand-in for the document renderer (ND2, attested by a
conformance report whose figures are illustrative). The flow's declared
nondeterminism classes (s4 ND0 with the limits-check digest, s5 ND2) are
checked at issuance; s1, s2, s3 and s6 are runtime-assigned ND0. s6 is the
flow's effect step: a stub policy callable allows it, so the chain holds
authorization evidence, the certificate and completion evidence. With
--degraded, s5 fails (render-timeout) and the run takes the declared,
latched on_fail edge to s6: convergent by declaration, the notification
sent without the document. Nothing here says the quote was right.
"""
import argparse
import pathlib
import secrets
import shutil
import sys
import tempfile
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from dec_authority import Authority, AuthorityStore, jcs, sha  # noqa: E402
from flow_runner import FlowRunner, StepImpl, StepResult  # noqa: E402
from runtime import Recorder, StepFailed, method_map  # noqa: E402

FLOW = ROOT / "examples" / "flow-bound" / "flows" / "quote-issue.flow.yaml"
METHODS = ROOT / "examples" / "methods"
IMAGE = sha(b"example-image")
DET_ENV = {"image_digest": IMAGE, "runtime": "det-runtime/1.4"}
GEN_ENV = {"image_digest": IMAGE, "runtime": "agent-runtime/2.1",
           "model": {"id": "example-lm", "version": "2026-06", "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 1024}}}
S5_METHOD = {"ref": "prompts/quote-document", "version": "1.0.0", "digest": sha(b"prompt-template-quote-document-1.0.0")}
S5_REPORT = {"contract": "quote-document.v1", "suite_digest": sha(b"quote-document-golden-scenarios-v1"),
             "probes": {"runs": 5, "agreement": 0.96}, "freshness": "2026-10-01"}
POLICY_VERSION = sha(b"policy-bundle-2026-10")
TRIGGER = {"sku": " qt-1000 ", "quantity": 3, "session_valid": True, "role": "customer", "unit_price": 149.99,
           "limit": 250000, "exposure": 182500, "template": "quote-document.v1", "customer_ref": "cust-4471"}


def method_ref(name: str) -> dict:
    base, version = name.rsplit("-", 1)
    return {"ref": f"methods/{base}", "version": version, "digest": sha((METHODS / f"{name}.json").read_bytes())}


def policy(request):
    """The policy callable: a stub that allows every action for ten minutes.
    It stands where a policy engine's decision would be recorded; the
    adapter records what it returns and nothing about how it decided."""
    now = datetime.now(timezone.utc)
    return {"decision": "allow", "policy_version": POLICY_VERSION, "as_of": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expiry": (now + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "reason": f"stub policy: {request.step_id} attempt {request.attempt} allowed"}


def task_grant(trace_id: str) -> str:
    """The digest of the task grant {task_id, scope, expiry} the run executes under (H3)."""
    return sha(jcs({"task_id": f"task-quote-{trace_id[:12]}", "scope": sha(b"scope:quote-issue:quote"),
                    "expiry": "2026-12-31T23:59:59Z"}))


def render(inputs):
    return {"document_id": "doc-8c21",
            "summary": f"Quote {inputs['request']['sku']} x{inputs['request']['quantity']} at {inputs['price']}, "
                       f"{inputs['decision']}d within limits; valid 30 days."}


def render_fails(inputs):
    raise StepFailed("render-timeout", outputs={"error": "render-timeout", "document_id": "none"})


def steps(degraded: bool) -> dict:
    return {
        "s1": StepImpl(lambda i: {"request": {"sku": i["sku"].strip().upper(), "quantity": int(i["quantity"])}}, "ND0",
                       method=method_ref("request-normalize-1.0.0")),
        "s2": StepImpl(lambda i: {"authorized": bool(i["session_valid"]) and i["role"] in ("customer", "agent")}, "ND0",
                       method=method_ref("session-policy-1.0.0")),
        "s3": StepImpl(lambda i: {"price": round(i["quantity"] * i["unit_price"], 2)}, "ND0",
                       method=method_ref("rate-card-price-1.0.0")),
        "s4": StepImpl(lambda i: {"decision": "approve" if i["exposure"] <= i["limit"] else "refer"}, "ND0"),   # method: declared
        "s5": StepImpl(render_fails if degraded else render, "ND2", method=S5_METHOD, environment=GEN_ENV,
                       evidence_detail=S5_REPORT,
                       claims=None if degraded else [{"kind": "value", "ref": {"step_id": "s4", "path": "/decision"}},
                                                     {"kind": "citation", "ref": {"step_id": "s3"}}]),
        "s6": StepImpl(lambda i: StepResult({"envelope": {"to": i["customer_ref"], "document_id": i["document_id"], "channel": "email"}},
                                            external_ref={"message_id": "msg-" + secrets.token_hex(6)}),
                       "ND0", method=method_ref("notification-envelope-1.0.0"), policy=policy,
                       idempotency_key=lambda state: f"quote-issue:{state['customer_ref']}:{state['document_id']}:notify"),
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run quote-issue@2.1.0 with the FlowRunner; write a verifiable run directory.")
    ap.add_argument("--out", help="run directory (default: examples/runtime/quote-issue[-degraded])")
    ap.add_argument("--degraded", action="store_true", help="s5 fails; the run takes its latched on_fail edge to s6")
    ap.add_argument("--flows", default=str(FLOW.parent), help="flow registry directory (default: examples/flow-bound/flows)")
    args = ap.parse_args(argv)
    out = pathlib.Path(args.out or (ROOT / "examples" / "runtime" / ("quote-issue-degraded" if args.degraded else "quote-issue")))
    shutil.rmtree(out, ignore_errors=True)                   # a regeneration replaces the whole run
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="dec-runtime-example-"))
    try:
        store = AuthorityStore(tmp / ".dec-authority")
        kid = store.init("operator.example")
        pkid = store.init_policy_authority("policy.operator.example")
        auth = Authority(store, method_map(METHODS), flow_registry=args.flows)

        def recorder(flow, trace_id=None):
            trace_id = trace_id or secrets.token_hex(16)
            return Recorder(auth, out, flow=flow, trace_id=trace_id, task_grant=task_grant(trace_id), environment=DET_ENV,
                            agent_version="quote-agent/1.0.0")
        runner = FlowRunner(FLOW, steps(args.degraded), recorder, default_outcome="allow")
        result = runner.run(TRIGGER)
        refusals = [e for e in store.log_entries() if e["event"] == "refused"]
    finally:
        shutil.rmtree(tmp, ignore_errors=True)               # the ephemeral keys die here
    print(f"keys {kid} (authority) and {pkid} (policy authority), ephemeral, discarded; trust bundle -> {out / 'trust-bundle.json'}")
    print(f"run {result.recorder.run_id} (run_id == trace_id): path {' '.join(result.path)}; "
          f"outcome {result.outcome}, termination {result.termination}; via {result.via}")
    for n in result.notes:
        print(f"  note: {n}")
    print(f"{len(result.certificates)} step certificate(s) + {len(result.recorder.members) - len(result.certificates)} evidence artifact(s) "
          f"+ run certificate in {out}; {len(refusals)} refusal(s) at the gate")
    rel = lambda p: p.relative_to(ROOT) if p.is_relative_to(ROOT) else p   # noqa: E731
    print(f"verify: python3 tools/verify_dec.py --dir {rel(out)} --flow-registry {rel(pathlib.Path(args.flows).resolve())} "
          "--methods examples/methods --require-convergent")
    return 0


if __name__ == "__main__":
    sys.exit(main())
