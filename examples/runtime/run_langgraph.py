#!/usr/bin/env python3
"""A three-node LangGraph graph whose nodes are certified steps (S4 unit R4;
the binding of ADR-0003): a deterministic calc -> a generation stub -> an
effect node. Leaves a verifiable, unbound run behind.

    pip install langgraph==0.2.60                 # or: pip install agent-dec[langgraph]
    python3 examples/runtime/run_langgraph.py     # -> examples/runtime/langgraph/
    python3 tools/verify_dec.py --dir examples/runtime/langgraph --methods examples/methods

Nodes:
  limits_check   ND0  methods/limits-check 3.1.0 (registered)  -> replayable certificate
  draft_summary  ND2  prompts/quote-summary 1.0.0 (a stub)      -> attestation (conformance report, illustrative figures)
  notify         ND0  methods/notification-envelope 1.0.0, an effect node: the stub policy allows it, so the chain
                      holds authorization evidence, the certificate and completion evidence

The graph's edges and state are LangGraph's own; the binding wraps the
nodes and records. As with run_quote_issue.py the keys are ephemeral and
the output is regenerated, never committed.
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
from dec_authority import Authority, AuthorityStore, sha  # noqa: E402
from runtime import Recorder, StepResult, method_map  # noqa: E402

METHODS = ROOT / "examples" / "methods"
IMAGE = sha(b"example-image")
DET_ENV = {"image_digest": IMAGE, "runtime": "det-runtime/1.4"}
GEN_ENV = {"image_digest": IMAGE, "runtime": "agent-runtime/2.1",
           "model": {"id": "example-lm", "version": "2026-06", "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 256}}}
SUMMARY_METHOD = {"ref": "prompts/quote-summary", "version": "1.0.0", "digest": sha(b"prompt-template-quote-summary-1.0.0")}
SUMMARY_REPORT = {"contract": "quote-summary.v1", "suite_digest": sha(b"quote-summary-golden-scenarios-v1"),
                  "probes": {"runs": 5, "agreement": 0.97}, "freshness": "2026-10-01"}
POLICY_VERSION = sha(b"policy-bundle-2026-10")


def method_ref(name: str) -> dict:
    base, version = name.rsplit("-", 1)
    return {"ref": f"methods/{base}", "version": version, "digest": sha((METHODS / f"{name}.json").read_bytes())}


def limits_check(state):
    return {"decision": "approve" if state["exposure"] <= state["limit"] else "refer"}


def draft_summary(state):
    """A stand-in for a generation step: the summary a model would draft."""
    return {"summary": f"Exposure {state['exposure']} against limit {state['limit']}: {state['decision']}d.",
            "document_id": "doc-" + secrets.token_hex(2)}


def notify(state):
    return StepResult({"envelope": {"to": state["customer_ref"], "document_id": state["document_id"], "channel": "email"}},
                      external_ref={"message_id": "msg-" + secrets.token_hex(6)})


def policy(request):
    now = datetime.now(timezone.utc)
    return {"decision": "allow", "policy_version": POLICY_VERSION, "as_of": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expiry": (now + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"), "reason": "stub policy: allowed"}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run a three-node certified LangGraph graph; write a verifiable run directory.")
    ap.add_argument("--out", default=str(ROOT / "examples" / "runtime" / "langgraph"))
    args = ap.parse_args(argv)
    try:
        from langgraph.graph import END, START, StateGraph
        from typing_extensions import TypedDict
    except ImportError as e:
        raise SystemExit(f"langgraph is not installed ({e}); pip install agent-dec[langgraph]")
    from adapters.langgraph_binding import certify_graph

    class State(TypedDict, total=False):
        limit: int
        exposure: int
        customer_ref: str
        decision: str
        summary: str
        document_id: str
        envelope: dict

    out = pathlib.Path(args.out)
    shutil.rmtree(out, ignore_errors=True)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="dec-langgraph-example-"))
    try:
        store = AuthorityStore(tmp / ".dec-authority")
        kid = store.init("operator.example")
        pkid = store.init_policy_authority("policy.operator.example")
        auth = Authority(store, method_map(METHODS))
        rec = Recorder(auth, out, environment=DET_ENV, agent_version="quote-graph/0.1.0")
        g = StateGraph(State)
        g.add_node("limits_check", limits_check)
        g.add_node("draft_summary", draft_summary)
        g.add_node("notify", notify)
        certify_graph(g, rec, {
            "limits_check": dict(klass="ND0", method=method_ref("limits-check-3.1.0")),
            "draft_summary": dict(klass="ND2", method=SUMMARY_METHOD, environment=GEN_ENV, evidence_detail=SUMMARY_REPORT),
            "notify": dict(klass="ND0", method=method_ref("notification-envelope-1.0.0"), effect=True, policy=policy),
        })
        g.add_edge(START, "limits_check")
        g.add_edge("limits_check", "draft_summary")
        g.add_edge("draft_summary", "notify")
        g.add_edge("notify", END)
        final = g.compile().invoke({"limit": 250000, "exposure": 182500, "customer_ref": "cust-4471"})
        rec.close(termination="completed")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"keys {kid} (authority) and {pkid} (policy authority), ephemeral, discarded; trust bundle -> {out / 'trust-bundle.json'}")
    print(f"run {rec.run_id}: nodes {' -> '.join(c['subject']['step_id'] for c in rec.certs)}; final state keys {sorted(final)}")
    print(f"{len(rec.certs)} step certificate(s) + {len(rec.members) - len(rec.certs)} evidence artifact(s) + run certificate in {out}")
    print(f"verify: python3 tools/verify_dec.py --dir {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out} --methods examples/methods")
    return 0


if __name__ == "__main__":
    sys.exit(main())
