#!/usr/bin/env python3
"""Authority lifecycle demo (run in CI).

Exercises spec/02-issuing-authority.md end-to-end in a temp directory:

  1. init authority; build a method registry from the committed example methods
  2. issue the three-step cargo run under key 1; verify via trust bundle
  3. policy gate: ND0 with unregistered method digest is REFUSED;
     ND2 without environment.model is REFUSED
  4. rotate; issue a second run under key 2; both runs verify
     (retired key valid inside its window)
  5. revoke key 1; run 1 now FAILS verification, run 2 still verifies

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
VERIFY = ROOT / "tools" / "verify_dec.py"
IMAGE = sha(b"example-image")
CHECKS = []


def expect(name, ok):
    CHECKS.append((name, ok))
    print(("PASS " if ok else "FAIL ") + name)


def verify(run_dir, bundle) -> int:
    r = subprocess.run([sys.executable, str(VERIFY), "--dir", str(run_dir),
                        "--trust-bundle", str(bundle)], capture_output=True, text=True)
    return r.returncode


def write_step(dirpath, cert, sid, in_payload, in_salt, out_payload, out_salt):
    (dirpath / f"step-{sid}.dec.json").write_text(json.dumps(cert, indent=2, sort_keys=True))
    d = dirpath / "disclosure"; d.mkdir(exist_ok=True)
    (d / f"{sid}-inputs.json").write_text(json.dumps({"payload": in_payload, "salt": in_salt}))
    (d / f"{sid}-outputs.json").write_text(json.dumps({"payload": out_payload, "salt": out_salt}))


def issue_cargo_run(auth: Authority, run_id: str, out_dir: pathlib.Path, m_margin, m_kglb):
    out_dir.mkdir(parents=True, exist_ok=True)
    # s1 — ND0 load margin
    i1 = {"payload_limit": 18600.0, "current_load": 14288.0}
    o1 = {"margin": i1["payload_limit"] - i1["current_load"]}
    ic, isalt = salted_commitment(i1); oc, osalt = salted_commitment(o1)
    c1 = auth.issue_step(run_id, "s1", "ND0", m_margin, ic, oc,
                         {"image_digest": IMAGE, "runtime": "det-runtime/1.4"},
                         {"type": "replay_recipe",
                          "detail": {"runtime_constraints": "det-runtime-profile-1", "replay": "bit"}})
    write_step(out_dir, c1, "s1", i1, isalt, o1, osalt)
    # s2 — ND2 constrained explanation
    i2 = {"margin": o1["margin"], "context": "load-planning"}
    o2 = {"explanation": "This leg can accept up to 4312 kg of additional cargo; "
                         "the limit is the certified maximum payload minus the weight already loaded."}
    ic, isalt = salted_commitment(i2); oc, osalt = salted_commitment(o2)
    c2 = auth.issue_step(run_id, "s2", "ND2",
                         {"ref": "prompts/load-limit-explainer", "version": "1.2.0",
                          "digest": sha(b"prompt-template-v1.2.0")},
                         ic, oc,
                         {"image_digest": IMAGE, "runtime": "agent-runtime/2.1",
                          "model": {"id": "example-lm", "version": "2026-06",
                                    "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 256}}},
                         {"type": "conformance_report",
                          "detail": {"contract": "ops-explainer.v1", "suite_digest": sha(b"golden-scenarios-v1"),
                                     "probes": {"runs": 5, "agreement": 0.97}, "freshness": "2026-07-10"}})
    write_step(out_dir, c2, "s2", i2, isalt, o2, osalt)
    # s3 — ND0 unit conversion
    i3 = {"kilograms": o1["margin"]}
    o3 = {"pounds": round(i3["kilograms"] * 2.20462, 1)}
    ic, isalt = salted_commitment(i3); oc, osalt = salted_commitment(o3)
    c3 = auth.issue_step(run_id, "s3", "ND0", m_kglb, ic, oc,
                         {"image_digest": IMAGE, "runtime": "det-runtime/1.4"},
                         {"type": "replay_recipe",
                          "detail": {"runtime_constraints": "det-runtime-profile-1", "replay": "bit"}})
    write_step(out_dir, c3, "s3", i3, isalt, o3, osalt)
    run = auth.issue_run(run_id, "ops-agent/0.9.0")
    (out_dir / "run.dec.json").write_text(json.dumps(run, indent=2, sort_keys=True))


def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="dec-authority-demo-"))
    try:
        store = AuthorityStore(tmp / ".dec-authority")
        k1 = store.init("operator.example")

        margin_file = METHODS / "cargo-load-margin-2.3.1.json"
        kglb_file = METHODS / "kg-to-lb-1.0.0.json"
        registry = {sha(margin_file.read_bytes()): {"profile": "det-runtime-profile-1", "ref": "methods/cargo-load-margin"},
                    sha(kglb_file.read_bytes()): {"profile": "det-runtime-profile-1", "ref": "methods/kg-to-lb"}}
        m_margin = {"ref": "methods/cargo-load-margin", "version": "2.3.1", "digest": sha(margin_file.read_bytes())}
        m_kglb = {"ref": "methods/kg-to-lb", "version": "1.0.0", "digest": sha(kglb_file.read_bytes())}
        auth = Authority(store, registry)

        # 1-2: issue run A under k1, verify via bundle
        issue_cargo_run(auth, "r-demo-a", tmp / "runA", m_margin, m_kglb)
        bundle = tmp / "trust-bundle.json"
        bundle.write_text(json.dumps(store.trust_bundle(), indent=2))
        expect("run A verifies via trust bundle (key 1)", verify(tmp / "runA", bundle) == 0)

        # 3: policy gate refusals
        try:
            auth.issue_step("r-x", "s1", "ND0",
                            {"ref": "methods/unreviewed", "version": "0.0.1", "digest": sha(b"unreviewed")},
                            salted_commitment({"a": 1})[0], salted_commitment({"b": 2})[0],
                            {"image_digest": IMAGE, "runtime": "det-runtime/1.4"},
                            {"type": "replay_recipe", "detail": {"replay": "bit"}})
            expect("ND0 refused for unregistered method", False)
        except PolicyError as e:
            expect(f"ND0 refused for unregistered method ({e})", True)
        try:
            auth.issue_step("r-y", "s1", "ND2",
                            {"ref": "prompts/p", "version": "1.0.0", "digest": sha(b"p")},
                            salted_commitment({"a": 1})[0], salted_commitment({"b": 2})[0],
                            {"image_digest": IMAGE, "runtime": "agent-runtime/2.1"},
                            {"type": "conformance_report", "detail": {}})
            expect("ND2 refused without environment.model", False)
        except PolicyError as e:
            expect(f"ND2 refused without environment.model ({e})", True)

        # 4: rotate, issue run B under k2, both verify
        k2 = store.rotate()
        auth2 = Authority(store, registry)
        issue_cargo_run(auth2, "r-demo-b", tmp / "runB", m_margin, m_kglb)
        bundle.write_text(json.dumps(store.trust_bundle(), indent=2))
        expect(f"run B verifies under rotated key ({k2})", verify(tmp / "runB", bundle) == 0)
        expect(f"run A still verifies (retired key {k1} inside window)", verify(tmp / "runA", bundle) == 0)

        # 5: revoke k1 — run A must fail, run B unaffected
        store.revoke(k1)
        bundle.write_text(json.dumps(store.trust_bundle(), indent=2))
        expect(f"run A FAILS after revoking {k1}", verify(tmp / "runA", bundle) == 1)
        expect("run B unaffected by revocation", verify(tmp / "runB", bundle) == 0)

        ok = all(v for _, v in CHECKS)
        print(("\nAUTHORITY DEMO: all checks passed" if ok else "\nAUTHORITY DEMO: FAILURES"))
        return 0 if ok else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
