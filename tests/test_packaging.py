"""Versions agree within the repo, hygiene (C9), packaging (C7), pinned dev
deps (C12), the mirrored typeset script header (resolution G), the vendored
diagram sources, and the canon byte-identities."""
import hashlib
import json
import re

from conftest import REPO, EXAMPLES, FLOWS, CANON

VERSION = "0.2.0"
RELEASE_DATE = "2026-10-10"
POLYDIAGRAM_COMMIT = "azimuth-ink/polydiagram@e768f1c"
CANON_SHA256 = "bcbf43158c31ab7b5ca5dde55de1fe48c81891eacc05def4f1d188a49beb148b"
LIMITS_CHECK_SHA256 = "fad9362bcab1866e2e08bfb0f98c5a199b01b231ad13b855dcee86444e43d6b6"

PYPROJECT = (REPO / "pyproject.toml").read_text()


def toml_pairs(text):
    """Minimal `"key" = "value"` / `key = "value"` reader (no tomllib on 3.10)."""
    return dict(re.findall(r'^\s*"?([^"=\s]+)"?\s*=\s*"([^"]*)"\s*$', text, re.M))


def test_software_versions_agree():
    assert toml_pairs(PYPROJECT)["version"] == VERSION
    cff = (REPO / "CITATION.cff").read_text()
    assert f"version: {VERSION}\n" in cff and f"date-released: {RELEASE_DATE}\n" in cff
    z = json.loads((REPO / ".zenodo.json").read_text())
    assert z["version"] == VERSION and "flow-bound" in z["description"] and "trace" in z["description"]
    init = (REPO / "src" / "agent_dec" / "__init__.py").read_text()
    assert f'__version__ = "{VERSION}"' in init
    assert f"## [{VERSION}] — {RELEASE_DATE}" in (REPO / "CHANGELOG.md").read_text()


def test_spec_versions_agree():
    assert (REPO / "spec" / "01-certificate-format.md").read_text().startswith("# DEC Certificate Format v0.2\n")
    assert (REPO / "spec" / "02-issuing-authority.md").read_text().startswith("# DEC Issuing Authority v0.2")
    schema = json.loads((REPO / "spec" / "schemas" / "dec.schema.json").read_text())
    assert schema["$defs"]["decVersion"]["enum"] == ["0.1", "0.2"]
    readme = (REPO / "README.md").read_text()
    assert "*Working name; open specification, v0.2 draft.*" in readme
    assert "## Versioning" in readme and "--flow-registry" in readme and "runtime-assigned" in readme
    assert "RFC 8785" in readme and "rfc8785" in readme
    assert "diagram.spec/v0.1" not in readme and "diagram.spec/v0.2" in readme
    assert "sequence diagrams" in readme and "interaction" in readme.lower()


def test_force_include_covers_every_tool_and_schema():
    pairs = toml_pairs(PYPROJECT)
    for tool in ("verify_dec", "dec_authority", "make_example", "authority_demo", "runtime", "flow_runner"):
        assert pairs[f"tools/{tool}.py"] == f"agent_dec/{tool}.py"
    assert pairs["spec/schemas/dec.schema.json"] == "agent_dec/schemas/dec.schema.json"
    assert pairs["tools/adapters/langgraph_binding.py"] == "agent_dec/adapters/langgraph.py"
    assert (REPO / "src" / "agent_dec" / "adapters" / "__init__.py").exists()
    assert re.search(r'^langgraph = \["langgraph==\d+\.\d+\.\d+"\]$', PYPROJECT, re.M)     # the pinned optional extra
    assert pairs["dec-verify"] == "agent_dec.verify_dec:main"
    assert pairs["dec-authority"] == "agent_dec.dec_authority:main"
    assert pairs["dec-make-example"] == "agent_dec.make_example:main"
    assert "rfc8785" in PYPROJECT and "cryptography" in PYPROJECT and "pyyaml" in PYPROJECT


def test_no_ds_store_and_gitignored():
    assert not [p for p in REPO.rglob(".DS_Store") if ".git" not in p.parts]
    assert ".DS_Store" in (REPO / ".gitignore").read_text().split()


def test_requirements_dev_pinned():
    lines = [l for l in (REPO / "requirements-dev.txt").read_text().splitlines() if l and not l.startswith("#")]
    names = {l.split("==")[0].lower() for l in lines}
    assert {"jsonschema", "cryptography", "pyyaml", "rfc8785", "pytest"} <= names
    assert all(re.match(r"^[a-zA-Z0-9_-]+==\d", l) for l in lines)


def test_typeset_paper_is_mirrored_with_header():
    lines = (REPO / "tools" / "typeset_paper.py").read_text().splitlines()
    assert lines[0].startswith("#!/usr/bin/env python3")
    assert lines[1] == f"# mirrored from {POLYDIAGRAM_COMMIT} — canonical copy lives there"


def test_migration_and_changelog_present():
    assert (REPO / "MIGRATION.md").exists()
    cl = (REPO / "CHANGELOG.md").read_text()
    assert "keepachangelog.com" in cl and "## [Unreleased]" in cl
    # the retired subset's docstring warning is preserved as history (decision H)
    assert "JCS-compatible subset" in cl and "Production implementations MUST use full RFC 8785" in cl
    assert 'json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)' in cl
    mig = (REPO / "MIGRATION.md").read_text()
    assert "dec_version" in mig and "dec-trust/0.1" in mig and "--flow-registry" in mig


def test_vendored_sources_recorded():
    src = (REPO / "docs" / "diagrams" / "SOURCE").read_text()
    assert f"commit: {POLYDIAGRAM_COMMIT}" in src
    for rel in ("docs/diagrams/schemas/diagram.schema.json", "docs/diagrams/schemas/flow.schema.json",
                "tools/vendor/validate_diagram.py"):
        assert rel in src and (REPO / rel).exists()
    assert not (REPO / "docs" / "diagrams" / "diagram.schema.json").exists()        # the v0.1 copy is gone
    schema = json.loads((REPO / "docs" / "diagrams" / "schemas" / "diagram.schema.json").read_text())
    assert schema["$id"].endswith("/diagram.spec/v0.2/diagram.schema.json")
    assert "#/$defs/interaction" in json.dumps(schema["oneOf"])
    header = (REPO / "tools" / "vendor" / "validate_diagram.py").read_text().splitlines()[0]
    assert header.startswith(f"# vendored from {POLYDIAGRAM_COMMIT}")


def test_canon_descriptor_and_method_artifact_byte_identical():
    flow = (FLOWS / "quote-issue.flow.yaml").read_bytes()
    assert flow == CANON.read_bytes()
    assert hashlib.sha256(flow).hexdigest() == CANON_SHA256
    art = (EXAMPLES / "methods" / "limits-check-3.1.0.json").read_bytes()
    assert hashlib.sha256(art).hexdigest() == LIMITS_CHECK_SHA256
    assert art == (b'{"method_kind":"calc.v0","output":"decision","params":["limit","exposure"],'
                   b'"procedure":"decision = \'approve\' if exposure <= limit else \'refer\'"}')
    assert b"sha256:" + LIMITS_CHECK_SHA256.encode() in flow


def test_wave1_files_untouched_by_code_changes():
    """The four Wave 1 files are normative inputs; guard a few sentences the
    implementation depends on."""
    spec1 = " ".join((REPO / "spec" / "01-certificate-format.md").read_text().split())
    assert "Without a registry, FB4 is reported as *unchecked*, never as passed." in spec1
    assert "`subject.step_id == subject.flow.step`" in spec1
    spec2 = " ".join((REPO / "spec" / "02-issuing-authority.md").read_text().split())
    assert "record a `class_downgrade` note" in spec2 and '"format": "dec-trust/0.2"' in spec2
    arch = (REPO / "docs" / "architecture.md").read_text()
    assert "sequenceDiagram" not in arch
    assert "dec-issuance.interaction.yaml" in arch and "dec-verification.interaction.yaml" in arch
    paper = (REPO / "paper" / "deterministic-execution-certificates-preprint.md").read_text()
    assert "fails verification with `flow-binding-mismatch` and nothing else" in paper
    assert "`examples/methods/limits-check-3.1.0.json`" in paper
