#!/usr/bin/env python3
"""CI check: docs/diagrams/*.topology.yaml validate against the vendored
diagram.spec/v0.1 schema (envelope) plus node/edge referential integrity."""
import json, pathlib, sys, yaml
from jsonschema import Draft202012Validator

ROOT = pathlib.Path(__file__).resolve().parents[1]
schema = json.loads((ROOT / "docs" / "diagrams" / "diagram.schema.json").read_text())
v = Draft202012Validator(schema)
rc = 0
for p in sorted((ROOT / "docs" / "diagrams").glob("*.topology.yaml")):
    doc = yaml.safe_load(p.read_text())
    errs = sorted(v.iter_errors(doc), key=lambda e: e.json_path)
    ids = {n["id"] for n in doc.get("nodes", [])}
    bad_refs = [e for e in doc.get("edges", []) if e["from"] not in ids or e["to"] not in ids]
    if errs or bad_refs:
        rc = 1
        for e in errs[:3]:
            print(f"FAIL {p.name}: {e.json_path}: {e.message[:100]}")
        for e in bad_refs:
            print(f"FAIL {p.name}: edge {e['id']} references unknown node")
    else:
        print(f"OK   {p.name} ({len(ids)} nodes, {len(doc.get('edges', []))} edges)")
sys.exit(rc)
