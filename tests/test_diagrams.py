"""Governed diagram documents: the Interaction documents mirror the message
tables of docs/architecture.md, bind to topology nodes, and are validated
(DG11) by the vendored polydiagram validator through check_topology.py; a
SOURCE drift is caught."""
import re
import shutil

import yaml

from conftest import REPO, TOOLS
import sys
sys.path.insert(0, str(TOOLS))
import check_topology as ct   # noqa: E402

DIAGRAMS = REPO / "docs" / "diagrams"
TOPO = yaml.safe_load((DIAGRAMS / "dec-components.topology.yaml").read_text())
ISSUANCE = yaml.safe_load((DIAGRAMS / "dec-issuance.interaction.yaml").read_text())
VERIFICATION = yaml.safe_load((DIAGRAMS / "dec-verification.interaction.yaml").read_text())
ARCH = (REPO / "docs" / "architecture.md").read_text()


def table(heading_fragment):
    """Rows (seq, from, to, event) of the first markdown table after the heading."""
    start = ARCH.index(heading_fragment)
    rows = []
    for line in ARCH[start:].splitlines():
        m = re.match(r"^\|\s*(\d+)\s*\|\s*(\w+)\s*\|\s*(\w+)\s*\|\s*`([a-z-]+)`", line)
        if m:
            rows.append((int(m.group(1)), m.group(2), m.group(3), m.group(4).replace("-", "_")))
        elif rows and not line.startswith("|"):
            break
    return rows


def test_check_topology_passes(capsys):
    assert ct.main([]) == 0
    out = capsys.readouterr().out
    assert "OK — 3 document(s) valid (1 topology, 0 layer, 0 view, 2 interaction)" in out
    assert "Mermaid sequence diagrams superseded by the Interaction documents" in out
    assert out.count("OK   SOURCE:") == 3


def test_topology_is_v02_with_flows_node():
    assert TOPO["apiVersion"] == "diagram.spec/v0.2"
    nodes = {n["id"]: n for n in TOPO["nodes"]}
    assert nodes["flows"]["component"] == "dec.flow-registry" and nodes["flows"]["group"] == "operator"
    edges = {(e["from"], e["to"]): e["label"] for e in TOPO["edges"]}
    assert edges[("authority", "flows")] == "flow lookup" and edges[("flows", "verifier")] == "flow resolution"


def test_interactions_mirror_architecture_tables():
    node_ids = {n["id"] for n in TOPO["nodes"]}
    for doc, heading, participants in (
            (ISSUANCE, "## Issuance (per step) and run closure", {"runtime", "authority", "registry", "flows", "keys", "store"}),
            (VERIFICATION, "## Verification (offline)", {"verifier", "bundle", "flows", "store", "methods"})):
        assert doc["apiVersion"] == "diagram.spec/v0.2" and doc["kind"] == "Interaction"
        assert doc["base"] == "docs/diagrams/dec-components.topology.yaml" and "flow" not in doc
        assert {p["id"] for p in doc["participants"]} == participants
        assert all(p["node"] in node_ids for p in doc["participants"])
        rows = table(heading)
        assert [(m["seq"], m["from"], m["to"], m["event"]) for m in doc["messages"]] == rows
        assert len(rows) in (13, 15)
    assert {p["id"]: p["node"] for p in VERIFICATION["participants"]}["methods"] == "registry"
    assert ISSUANCE["messages"][14]["kind"] == "async"
    assert [m["event"] for m in VERIFICATION["messages"]][-2:] == ["evidence_verdict", "conformance_reading"]


def test_dg11_negatives_through_vendored_validator(tmp_path, capsys):
    vd = ct.load_vendored_validator()
    shutil.copytree(DIAGRAMS, tmp_path / "docs" / "diagrams")
    p = tmp_path / "docs" / "diagrams" / "dec-issuance.interaction.yaml"
    for mutate, expected in (
            (lambda d: d["participants"].__setitem__(0, {"id": "runtime", "node": "nope"}), "DG11: participant 'runtime' node 'nope'"),
            (lambda d: d["messages"].__setitem__(1, {**d["messages"][1], "seq": 1}), "DG11: seq 1 is not greater"),
            (lambda d: d["messages"].__setitem__(0, {**d["messages"][0], "to": "ghost"}), "DG11: to 'ghost' is not a participant"),
            (lambda d: d["messages"].__setitem__(0, {**d["messages"][0], "event": "step-boundary"}), "schema: ")):
        d = yaml.safe_load((DIAGRAMS / "dec-issuance.interaction.yaml").read_text())
        mutate(d)
        p.write_text(yaml.safe_dump(d, sort_keys=False))
        assert vd["main"](["--root", str(tmp_path), "docs/diagrams/dec-issuance.interaction.yaml"]) == 1
        assert expected in capsys.readouterr().out


def test_source_drift_is_caught(tmp_path, monkeypatch, capsys):
    shutil.copytree(REPO / "docs", tmp_path / "docs")
    shutil.copytree(REPO / "tools", tmp_path / "tools")
    monkeypatch.setattr(ct, "ROOT", tmp_path)
    monkeypatch.setattr(ct, "DIAGRAMS", tmp_path / "docs" / "diagrams")
    monkeypatch.setattr(ct, "SOURCE", tmp_path / "docs" / "diagrams" / "SOURCE")
    monkeypatch.setattr(ct, "VENDORED_VALIDATOR", tmp_path / "tools" / "vendor" / "validate_diagram.py")
    assert ct.check_source() == 0
    s = tmp_path / "docs" / "diagrams" / "schemas" / "diagram.schema.json"
    s.write_text(s.read_text() + "\n")
    assert ct.check_source() == 1
    assert "FAIL SOURCE: docs/diagrams/schemas/diagram.schema.json sha256" in capsys.readouterr().out
