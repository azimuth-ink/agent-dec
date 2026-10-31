"""The runtime example scripts (S4 unit R4): each is run as a program into a
scratch directory with ephemeral keys, and the run it leaves behind is
read by the verifier exactly as CI reads it. The committed artifacts are
the scripts; their output is regenerated and ignored by git."""
import subprocess
import sys

import pytest

from conftest import EXAMPLES, FLOWS, METHODS, REPO, run_verifier

RUNTIME = EXAMPLES / "runtime"


def run_script(name, *args):
    p = subprocess.run([sys.executable, "-W", "ignore", str(RUNTIME / name), *map(str, args)], cwd=REPO,
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert p.returncode == 0, p.stdout
    return p.stdout


def test_run_quote_issue_verifies_convergent(tmp_path, capsys):
    out = run_script("run_quote_issue.py", "--out", tmp_path / "qi")
    assert "path s1 s2 s3 s4 s5 s6; outcome allow, termination completed" in out and "0 refusal(s) at the gate" in out
    assert "ephemeral, discarded" in out
    assert sorted(p.name for p in (tmp_path / "qi").glob("*.json")) == [
        "authorization-s6.dec.json", "completion-s6.dec.json", "run.dec.json", "step-s1.dec.json", "step-s2.dec.json",
        "step-s3.dec.json", "step-s4.dec.json", "step-s5.dec.json", "step-s6.dec.json", "trust-bundle.json"]
    rc, o = run_verifier(capsys, "--dir", tmp_path / "qi", "--flow-registry", FLOWS, "--methods", METHODS, "--require-convergent")
    assert rc == 0, o
    assert "verified-replayed  s4  class=ND0  method=methods/limits-check@3.1.0" in o
    assert "claims (step 1c): 2 claim(s) on 1 certificate(s): 2 checked, 0 UNCHECKED" in o
    assert "(c) grant agreement (B13) checked on 7 member(s)" in o and "reading:  convergent" in o and "FINDING" not in o


def test_run_quote_issue_degraded_verifies_convergent_by_declaration(tmp_path, capsys):
    out = run_script("run_quote_issue.py", "--degraded", "--out", tmp_path / "deg")
    assert "note: s5 -> s6 (on_fail, latched)" in out and "'s6': 'on_fail'" in out
    rc, o = run_verifier(capsys, "--dir", tmp_path / "deg", "--flow-registry", FLOWS, "--methods", METHODS, "--require-convergent")
    assert rc == 0, o
    assert "realized: s1 s2 s3 s4 s5 ->s6" in o and "degraded: s5 -> s6 (on_fail, latched)" in o and "reading:  convergent" in o


def test_run_langgraph_verifies(tmp_path, capsys):
    pytest.importorskip("langgraph")
    out = run_script("run_langgraph.py", "--out", tmp_path / "lg")
    assert "nodes limits_check -> draft_summary -> notify" in out
    rc, o = run_verifier(capsys, "--dir", tmp_path / "lg", "--methods", METHODS)
    assert rc == 0, o
    assert "verified-replayed  limits_check" in o and "verified-attested  draft_summary" in o and "verified-replayed  notify" in o
    assert "(a) authorization checked on 1 effect step(s)" in o and "FINDING" not in o


def test_generated_output_is_ignored_and_scripts_are_tracked():
    ignore = (REPO / ".gitignore").read_text().split()
    assert "examples/runtime/*/" in ignore
    assert (REPO / "tools" / "run_examples.sh").exists() and (RUNTIME / "run_quote_issue.py").exists()
    if not (REPO / ".git").exists():
        pytest.skip("not a git checkout (sdist): tracked-file check not applicable")
    tracked = subprocess.run(["git", "ls-files", "examples/runtime"], cwd=REPO, stdout=subprocess.PIPE, text=True).stdout.split()
    assert "examples/runtime/run_quote_issue.py" in tracked and "examples/runtime/run_langgraph.py" in tracked
    assert not [t for t in tracked if t.endswith(".dec.json")]
