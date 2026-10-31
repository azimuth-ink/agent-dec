"""The LangGraph binding (S4 unit R3; ADR-0003): graph nodes as steps — the
state a node receives is its certified inputs, the delta it returns its
certified outputs; an effect node goes through the policy callable; a
non-JSON state value is a documented error. Skipped when langgraph is not
installed (the optional extra `agent-dec[langgraph]`)."""
import pytest

langgraph = pytest.importorskip("langgraph")
from langgraph.graph import END, START, StateGraph  # noqa: E402
from typing_extensions import TypedDict  # noqa: E402

from conftest import ATTEST, DET_ENV, GEN_ENV, METHODS, POLICY_VERSION, run_verifier, da, method  # noqa: E402
import runtime as rt  # noqa: E402
from adapters.langgraph_binding import EffectNotCompleted, certified_node, certify_graph  # noqa: E402


class State(TypedDict, total=False):
    limit: int
    exposure: int
    decision: str
    summary: str
    customer_ref: str
    document_id: str
    envelope: dict


def limits_check(state):
    return {"decision": "approve" if state["exposure"] <= state["limit"] else "refer"}


def draft_summary(state, config):
    return {"summary": f"Quote {state['decision']}d within limits.", "document_id": "doc-8c21"}


def notify(state):
    return {"envelope": {"to": state["customer_ref"], "document_id": state["document_id"], "channel": "email"}}


def allow(req):
    return {"decision": "allow", "policy_version": POLICY_VERSION}


def deny(req):
    return {"decision": "deny", "policy_version": POLICY_VERSION, "reason": "policy-unavailable"}


SUMMARY_METHOD = {"ref": "prompts/quote-summary", "version": "1.0.0", "digest": da.sha(b"quote-summary-1.0.0")}
STATE = {"limit": 250000, "exposure": 182500, "customer_ref": "cust-4471"}


@pytest.fixture
def auth(tmp_path):
    store = da.AuthorityStore(tmp_path / ".dec-authority")
    store.init("operator.example")
    store.init_policy_authority("policy.operator.example")
    return da.Authority(store, rt.method_map(METHODS))


def declarations(policy=allow):
    return {
        "limits_check": dict(klass="ND0", method=method("limits-check-3.1.0")),
        "draft_summary": dict(klass="ND2", method=SUMMARY_METHOD, environment=GEN_ENV, evidence_detail=ATTEST["detail"]),
        "notify": dict(klass="ND0", method=method("notification-envelope-1.0.0"), effect=True, policy=policy),
    }


def build(rec, policy=allow, *, via_certify_graph=True):
    g = StateGraph(State)
    if via_certify_graph:
        g.add_node("limits_check", limits_check)
        g.add_node("draft_summary", draft_summary)
        g.add_node("notify", notify)
        certify_graph(g, rec, declarations(policy))
    else:
        for name, fn in (("limits_check", limits_check), ("draft_summary", draft_summary), ("notify", notify)):
            g.add_node(name, certified_node(rec, name, fn, **declarations(policy)[name]))
    g.add_edge(START, "limits_check")
    g.add_edge("limits_check", "draft_summary")
    g.add_edge("draft_summary", "notify")
    g.add_edge("notify", END)
    return g.compile()


@pytest.mark.parametrize("via_certify_graph", [True, False])
def test_three_node_graph_produces_a_verifiable_run(auth, tmp_path, capsys, via_certify_graph):
    rec = rt.Recorder(auth, tmp_path / "run", environment=DET_ENV)
    final = build(rec, via_certify_graph=via_certify_graph).invoke(STATE)
    assert final["decision"] == "approve" and final["envelope"]["document_id"] == "doc-8c21"
    rec.close(termination="completed")
    assert [c["subject"]["step_id"] for c in rec.certs] == ["limits_check", "draft_summary", "notify"]
    # inputs = the state the node received; outputs = the delta it returned
    import json
    d = tmp_path / "run" / "disclosure"
    assert json.loads((d / "limits_check-inputs.json").read_text())["payload"] == STATE
    assert json.loads((d / "limits_check-outputs.json").read_text())["payload"] == {"decision": "approve"}
    assert json.loads((d / "draft_summary-inputs.json").read_text())["payload"] == {**STATE, "decision": "approve"}
    assert [n for n, _ in rec.members][-3:] == ["authorization-notify.dec.json", "step-notify.dec.json", "completion-notify.dec.json"]
    rc, o = run_verifier(capsys, "--dir", tmp_path / "run", "--methods", METHODS)
    assert rc == 0, o
    assert "verified-replayed  limits_check" in o and "verified-attested  draft_summary" in o and "verified-replayed  notify" in o
    assert "(a) authorization checked on 1 effect step(s)" in o and "FINDING" not in o and "RUN VERDICT: verified" in o


def test_denied_effect_node_is_not_executed_and_raises(auth, tmp_path):
    rec = rt.Recorder(auth, tmp_path / "run", environment=DET_ENV)
    calls = []

    def send(state):
        calls.append(1)
        return notify(state)
    g = StateGraph(State)
    g.add_node("notify", certified_node(rec, "notify", send, klass="ND0", method=method("notification-envelope-1.0.0"),
                                        effect=True, policy=deny))
    g.add_edge(START, "notify")
    g.add_edge("notify", END)
    with pytest.raises(EffectNotCompleted) as e:
        g.compile().invoke({**STATE, "document_id": "doc-1"})
    assert e.value.status == "denied" and calls == [] and [n for n, _ in rec.members] == ["authorization-notify.dec.json"]
    with pytest.raises(rt.AdapterError, match="needs a policy callable"):
        certified_node(rec, "notify", send, klass="ND0", method=method("notification-envelope-1.0.0"), effect=True)


def test_non_json_state_and_undeclared_nodes_are_errors(auth, tmp_path):
    rec = rt.Recorder(auth, tmp_path / "run", environment=DET_ENV)

    class Blob:
        pass
    g = StateGraph(dict)
    g.add_node("limits_check", certified_node(rec, "limits_check", limits_check, klass="ND0", method=method("limits-check-3.1.0")))
    g.add_edge(START, "limits_check")
    g.add_edge("limits_check", END)
    with pytest.raises(rt.AdapterError, match=r"limits_check state/blob: Blob is not JSON"):
        g.compile().invoke({**STATE, "blob": Blob()})
    g2 = StateGraph(dict)
    g2.add_node("limits_check", lambda s: {"decision": Blob()})
    certify_graph(g2, rec, {"limits_check": dict(klass="ND0", method=method("limits-check-3.1.0"))})
    g2.add_edge(START, "limits_check")
    g2.add_edge("limits_check", END)
    with pytest.raises(rt.AdapterError, match=r"limits_check delta/decision: Blob is not JSON"):
        g2.compile().invoke(STATE)
    assert rec.certs == []
    g3 = StateGraph(dict)
    g3.add_node("limits_check", limits_check)
    g3.add_node("notify", notify)
    with pytest.raises(rt.AdapterError, match="no declaration for node\\(s\\) notify"):
        certify_graph(g3, rec, {"limits_check": dict(klass="ND0", method=method("limits-check-3.1.0"))})


def test_node_returning_none_commits_an_empty_delta_and_step_id_can_differ(auth, tmp_path):
    rec = rt.Recorder(auth, tmp_path / "run", environment=DET_ENV)
    g = StateGraph(dict)
    g.add_node("Audit Log", lambda s: None)
    certify_graph(g, rec, {"Audit Log": dict(step_id="audit", klass="ND2", method=SUMMARY_METHOD, environment=GEN_ENV)})
    g.add_edge(START, "Audit Log")
    g.add_edge("Audit Log", END)
    g.compile().invoke(STATE)
    assert rec.certs[0]["subject"]["step_id"] == "audit"
    import json
    assert json.loads((tmp_path / "run" / "disclosure" / "audit-outputs.json").read_text())["payload"] == {}
