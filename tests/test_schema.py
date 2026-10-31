"""dec.schema.json v0.2: the fields spec/01 defines, their patterns, the
dec_version enum, additionalProperties: false, and that a v0.1 document may
carry none of the v0.2 fields."""
import copy
import json

import pytest
from jsonschema import Draft202012Validator

from conftest import REPO, EXAMPLES, FLOW_BOUND, LEGACY, TRACE

SCHEMA = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
V = Draft202012Validator(SCHEMA)


def errors(doc):
    return sorted(f"{e.json_path}: {e.message}" for e in V.iter_errors(doc))


def load(p):
    return json.loads(p.read_text())


def test_schema_identity():
    Draft202012Validator.check_schema(SCHEMA)
    assert SCHEMA["$id"] == "https://azimuth.ink/schemas/dec/v0.2/dec.schema.json"
    assert SCHEMA["title"] == "Deterministic Execution Certificate v0.2"
    assert "subset" not in SCHEMA["description"]
    assert "RFC 8785" in SCHEMA["description"]
    assert SCHEMA["$defs"]["decVersion"]["enum"] == ["0.1", "0.2"]


def test_field_shapes_per_spec_01():
    d = SCHEMA["$defs"]
    assert d["traceId"]["pattern"] == "^[0-9a-f]{32}$"
    sf = d["stepFlowBinding"]
    assert sf["required"] == ["id", "version", "step"] and sf["additionalProperties"] is False
    assert sf["properties"]["step"]["$ref"] == "#/$defs/stepId"
    assert sf["properties"]["version"]["$ref"] == "#/$defs/semver"
    assert d["stepCertificate"]["properties"]["method"]["properties"]["version"]["$ref"] == "#/$defs/semver"
    assert d["stepId"]["pattern"] == "^[a-z][a-z0-9_-]{0,31}$"
    assert d["flowId"]["pattern"] == "^[a-z][a-z0-9]*(-[a-z0-9]+)*$"
    rf = d["runFlowBinding"]
    assert rf["required"] == ["id", "version"] and "step" not in rf["properties"] and rf["additionalProperties"] is False
    step_subject = d["stepCertificate"]["properties"]["subject"]
    # revision 2026-10-11 (H4, H3): + idempotency_key_commitment, attempt_id, task_grant_commitment; the Wave 2 set is otherwise unchanged
    assert set(step_subject["properties"]) == {"run_id", "step_id", "class", "flow", "trace_id",
                                               "idempotency_key_commitment", "attempt_id", "task_grant_commitment"}
    assert step_subject["required"] == ["run_id", "step_id", "class"]
    run_subject = d["runCertificate"]["properties"]["subject"]
    assert set(run_subject["properties"]) == {"run_id", "flow", "trace_id"}
    entry = d["runCertificate"]["properties"]["manifest"]["properties"]["steps"]["items"]
    # revision 2026-10-11 (D11): + via; the Wave 2 set is otherwise unchanged
    assert set(entry["properties"]) == {"step_id", "class", "cert_digest", "flow_step", "via", "completion"}
    assert "nd_class" not in entry["properties"]
    manifest = d["runCertificate"]["properties"]["manifest"]
    assert set(manifest["properties"]) == {"agent_version", "steps", "outcome", "termination", "terminated_at", "children"}
    assert manifest["required"] == ["agent_version", "steps"]


def test_additional_properties_false_everywhere():
    def walk(node, path="$"):
        if isinstance(node, dict):
            if node.get("type") == "object" and "properties" in node and "detail" not in path:
                assert node.get("additionalProperties") is False, path
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
    walk(SCHEMA)


def committed(paths):
    """The committed example set only: examples/runtime/*/ holds output the
    runtime example scripts regenerate with ephemeral keys (git-ignored)."""
    return sorted(p for p in paths if "runtime" not in p.relative_to(EXAMPLES).parts[:1])


@pytest.mark.parametrize("p", committed(EXAMPLES.rglob("*.dec.json")) + committed(EXAMPLES.rglob("approvals/*.json"))
                         + sorted(LEGACY.glob("*.dec.json")),
                         ids=lambda p: str(p.relative_to(REPO)))
def test_committed_examples_validate(p):
    """Every committed artifact — step certificates, evidence artifacts,
    approvals, run certificates, in every run directory — validates."""
    assert errors(load(p)) == []


def test_v01_shape_validates_and_v01_may_not_carry_bindings():
    s1 = load(LEGACY / "step-s1.dec.json")
    assert s1["dec_version"] == "0.1" and errors(s1) == []
    d = copy.deepcopy(s1); d["dec_version"] = "0.2"
    assert errors(d) == []                                    # the v0.1 shape is a valid v0.2 certificate
    d = copy.deepcopy(s1); d["subject"]["flow"] = {"id": "quote-issue", "version": "2.1.0", "step": "s1"}
    assert errors(d) != []
    d = copy.deepcopy(s1); d["subject"]["trace_id"] = TRACE
    assert errors(d) != []
    run = load(LEGACY / "run.dec.json")
    d = copy.deepcopy(run); d["manifest"]["steps"][0]["flow_step"] = "s1"
    assert errors(d) != []
    d = copy.deepcopy(run); d["subject"]["flow"] = {"id": "quote-issue", "version": "2.1.0"}
    assert errors(d) != []


def test_v02_binding_fields():
    s4 = load(FLOW_BOUND / "step-s4.dec.json")
    assert s4["subject"]["flow"] == {"id": "quote-issue", "version": "2.1.0", "step": "s4"}
    assert s4["subject"]["trace_id"] == s4["subject"]["run_id"]
    for bad in ({"id": "Quote", "version": "2.1.0", "step": "s4"}, {"id": "quote-issue", "version": "2.0", "step": "s4"},
                {"id": "quote-issue", "version": "2.1.0", "step": "S4"}, {"id": "quote-issue", "version": "2.1.0"},
                {"id": "quote-issue", "version": "2.1.0", "step": "s4", "x": 1}):
        d = copy.deepcopy(s4); d["subject"]["flow"] = bad
        assert errors(d) != [], bad
    for bad in (TRACE.upper(), TRACE[:31], TRACE + "0", "r-abc"):
        d = copy.deepcopy(s4); d["subject"]["trace_id"] = bad
        assert errors(d) != [], bad
    run = load(FLOW_BOUND / "run.dec.json")
    assert run["subject"]["flow"] == {"id": "quote-issue", "version": "2.1.0"}
    assert [m["flow_step"] for m in run["manifest"]["steps"]] == ["s1", "s2", "s3", "s4", "s5", "s6"]
    d = copy.deepcopy(run); d["subject"]["flow"]["step"] = "s1"
    assert errors(d) != []                                    # run subject.flow carries no step
    d = copy.deepcopy(run); d["manifest"]["steps"][0]["nd_class"] = "ND0"
    assert errors(d) != []                                    # no nd_class mirror
    d = copy.deepcopy(run); d["manifest"]["steps"][0]["flow_step"] = "S1"
    assert errors(d) != []
    d = copy.deepcopy(s4); d["dec_version"] = "0.3"
    assert errors(d) != []
