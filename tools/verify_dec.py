#!/usr/bin/env python3
"""DEC reference verifier (offline).

Implements the verification procedure from the companion paper (§5):

  1. Structural  — schema-validate every certificate; check chain arithmetic
                   (each chain.prev == digest of canonical signed predecessor;
                   run cert's manifest digests and head match).
  2. Signatures  — Ed25519 against the issuer key, resolved either from a
                   single --pubkey PEM or from a --trust-bundle (dec-trust/0.1):
                   (issuer.id, key_id) lookup; revoked keys always fail;
                   issued_at must fall inside the key's validity window.
  3. Disclosure  — when payload+salt files are present, recompute salted
                   commitments; mismatch names the field.
  4. Replay      — ND0 steps with disclosed inputs and a resolvable method are
                   re-executed in the bundled mini deterministic runtime
                   (calc.v0); output must match the disclosed
                   output payload bit-for-bit AND its commitment.

Per-step verdicts: verified-replayed | verified-attested | FAILED(...).
Exit 0 only if every check passes.

Usage:
  verify_dec.py --dir examples --pubkey examples/issuer-pubkey.pem
"""
import argparse
import base64
import hashlib
import json
import pathlib
import sys

from jsonschema import Draft202012Validator
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.exceptions import InvalidSignature

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "spec" / "schemas" / "dec.schema.json").read_text())


def jcs(obj) -> bytes:
    # JCS-compatible subset (sorted keys, minimal separators, UTF-8).
    # Production: full RFC 8785.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cert_digest(signed_cert: dict) -> str:
    return sha(jcs(signed_cert))


# ---- bundled mini deterministic runtime (det-runtime-profile-1 subset) ----
def execute_method(method_doc: dict, inputs: dict):
    kind = method_doc.get("method_kind")
    if kind == "calc.v0":
        # Only reviewed procedure shapes are supported — no eval, no ambient state.
        proc = method_doc.get("procedure")
        if proc == "margin = payload_limit - current_load":
            return {"margin": inputs["payload_limit"] - inputs["current_load"]}
        if proc == "pounds = round(kilograms * 2.20462, 1)":
            return {"pounds": round(inputs["kilograms"] * 2.20462, 1)}
        raise ValueError("unknown calc.v0 procedure")
    raise ValueError(f"unsupported method_kind: {kind}")


def verify_signature(cert: dict, pubkey) -> bool:
    unsigned = {k: v for k, v in cert.items() if k != "signature"}
    sig = base64.b64decode(cert["signature"]["value"])
    try:
        pubkey.verify(sig, jcs(unsigned))
        return True
    except InvalidSignature:
        return False


def check_commitment(commit_obj: dict, disclosure_path: pathlib.Path):
    if not disclosure_path.exists():
        return None, None  # nothing disclosed; commitment stands unopened
    d = json.loads(disclosure_path.read_text())
    recomputed = sha(d["salt"].encode() + jcs(d["payload"]))
    return recomputed == commit_obj["commitment"], d["payload"]


def build_resolver(args):
    """Return resolve(cert) -> (pubkey|None, reason|None)."""
    if args.trust_bundle:
        bundle = json.loads(pathlib.Path(args.trust_bundle).read_text())
        iid = bundle["issuer"]["id"]
        keys = {}
        for k in bundle["keys"]:
            keys[(iid, k["key_id"])] = {
                "pub": load_pem_public_key(k["public_key_pem"].encode()),
                "status": k["status"],
                "not_before": k["not_before"],
                "not_after": k.get("not_after"),
            }

        def resolve(cert):
            ident = (cert["issuer"]["id"], cert["issuer"]["key_id"])
            e = keys.get(ident)
            if e is None:
                return None, f"issuer key {ident[0]}/{ident[1]} not in trust bundle"
            if e["status"] == "revoked":
                return None, f"key {ident[1]} is revoked"
            ts = cert["issued_at"]  # fixed-format zulu timestamps: string compare is order-correct
            if ts < e["not_before"] or (e["not_after"] and ts > e["not_after"]):
                return None, f"issued_at outside key {ident[1]} validity window"
            return e["pub"], None
        return resolve

    pub = load_pem_public_key(pathlib.Path(args.pubkey).read_bytes())
    return lambda cert: (pub, None)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(ROOT / "examples"))
    ap.add_argument("--pubkey", default=str(ROOT / "examples" / "issuer-pubkey.pem"))
    ap.add_argument("--trust-bundle", help="dec-trust/0.1 bundle; overrides --pubkey")
    args = ap.parse_args()
    ex = pathlib.Path(args.dir)
    disclose = ex / "disclosure"

    Draft202012Validator.check_schema(SCHEMA)
    validator = Draft202012Validator(SCHEMA)
    resolve = build_resolver(args)

    steps = []
    for p in sorted(ex.glob("step-*.dec.json")):
        steps.append((p, json.loads(p.read_text())))
    run_path = ex / "run.dec.json"
    run = json.loads(run_path.read_text())
    steps.sort(key=lambda t: t[1]["chain"]["position"])

    failures = []

    def fail(msg):
        failures.append(msg)
        print(f"  FAILED    {msg}")

    # 1. structural + 2. signatures + chain
    prev = "genesis"
    for p, c in steps:
        errs = list(validator.iter_errors(c))
        if errs:
            fail(f"{p.name}: schema: {errs[0].json_path}: {errs[0].message[:100]}")
            continue
        if c["chain"]["prev"] != prev:
            fail(f"{p.name}: chain.prev mismatch (expected {prev[:23]}…)")
        if c["subject"]["class"] in ("ND1", "ND2", "ND3") and "model" not in c["environment"]:
            fail(f"{p.name}: class {c['subject']['class']} requires environment.model")
        key, why = resolve(c)
        if key is None:
            fail(f"{p.name}: {why}")
        elif not verify_signature(c, key):
            fail(f"{p.name}: signature invalid")
        prev = cert_digest(c)

    if list(validator.iter_errors(run)):
        e = list(validator.iter_errors(run))[0]
        fail(f"run.dec.json: schema: {e.json_path}: {e.message[:100]}")
    rkey, rwhy = resolve(run)
    if rkey is None:
        fail(f"run.dec.json: {rwhy}")
    elif not verify_signature(run, rkey):
        fail("run.dec.json: signature invalid")
    if run["head"] != prev:
        fail("run.dec.json: head does not match final step digest")
    for m, (p, c) in zip(run["manifest"]["steps"], steps):
        if m["cert_digest"] != cert_digest(c) or m["step_id"] != c["subject"]["step_id"]:
            fail(f"run.dec.json: manifest entry mismatch for {m['step_id']}")

    # 3. disclosure + 4. ND0 replay
    for p, c in steps:
        sid, klass = c["subject"]["step_id"], c["subject"]["class"]
        in_ok, in_payload = check_commitment(c["inputs"], disclose / f"{sid}-inputs.json")
        out_ok, out_payload = check_commitment(c["outputs"], disclose / f"{sid}-outputs.json")
        for label, ok in (("inputs", in_ok), ("outputs", out_ok)):
            if ok is False:
                fail(f"{p.name}: disclosed {label} do not match commitment")

        verdict = "verified-attested"
        if klass == "ND0" and in_payload is not None:
            method_file = ROOT / "examples" / "methods" / (
                c["method"]["ref"].split("/")[-1] + f"-{c['method']['version']}.json"
            )
            if not method_file.exists():
                fail(f"{p.name}: ND0 method artifact not found for replay")
            else:
                mbytes = method_file.read_bytes()
                if sha(mbytes) != c["method"]["digest"]:
                    fail(f"{p.name}: method digest mismatch — artifact is not the certified version")
                else:
                    replayed = execute_method(json.loads(mbytes), in_payload)
                    if out_payload is not None and replayed != out_payload:
                        fail(f"{p.name}: replay output != disclosed output")
                    else:
                        verdict = "verified-replayed"
        if not any(p.name in f for f in failures):
            print(f"  {verdict:<18} {sid}  class={klass}  method={c['method']['ref']}@{c['method']['version']}")

    if failures:
        print(f"\nRUN VERDICT: FAILED ({len(failures)} finding(s))")
        return 1
    print(f"\nRUN VERDICT: verified — run {run['subject']['run_id']}, "
          f"{len(steps)} steps, chain intact, all signatures valid")
    return 0


if __name__ == "__main__":
    sys.exit(main())
