#!/usr/bin/env python3
"""Generate the worked signed example: a three-step agent run.

  s1  ND0  cargo load-margin calculation           -> replayable certificate
  s2  ND2  load-limit explanation (constrained gen)-> conformance attestation
  s3  ND0  kg-to-lb unit conversion                -> replayable certificate

Writes: step certificates, run certificate, issuer public key, method
artifacts, and disclosure files (payload + salt) enabling commitment checks
and ND0 replay by tools/verify_dec.py. The private key is ephemeral and
discarded — the committed example is verifiable, not re-signable, which is
the point.

Note on canonicalization: digests and signatures use a JCS-compatible subset
(UTF-8, sorted keys, minimal separators). Production implementations MUST
use full RFC 8785; the subset is exact for this example's value types.
"""
import base64
import hashlib
import json
import pathlib
import secrets
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = pathlib.Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
METHODS = EX / "methods"
DISCLOSE = EX / "disclosure"


def jcs(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def salted_commitment(payload) -> tuple[str, str]:
    salt = secrets.token_hex(16)
    return sha(salt.encode() + jcs(payload)), salt


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sign(cert: dict, key: Ed25519PrivateKey) -> dict:
    unsigned = {k: v for k, v in cert.items() if k != "signature"}
    sig = key.sign(jcs(unsigned))
    cert["signature"] = {"alg": "Ed25519", "value": base64.b64encode(sig).decode()}
    return cert


def cert_digest(signed_cert: dict) -> str:
    return sha(jcs(signed_cert))


def main():
    for d in (EX, METHODS, DISCLOSE):
        d.mkdir(parents=True, exist_ok=True)

    key = Ed25519PrivateKey.generate()
    (EX / "issuer-pubkey.pem").write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    issuer = {"id": "operator.example", "key_id": "k-2026-07"}
    run_id = "r-" + secrets.token_hex(6)
    image = sha(b"example-image")

    # ---- methods (content-addressed, reviewed artifacts) ----
    m_margin = {
        "method_kind": "calc.v0",
        "procedure": "margin = payload_limit - current_load",
        "params": ["payload_limit", "current_load"],
        "output": "margin",
    }
    p_margin = METHODS / "cargo-load-margin-2.3.1.json"
    p_margin.write_bytes(jcs(m_margin))

    m_convert = {
        "method_kind": "calc.v0",
        "procedure": "pounds = round(kilograms * 2.20462, 1)",
        "params": ["kilograms"],
        "output": "pounds",
    }
    p_convert = METHODS / "kg-to-lb-1.0.0.json"
    p_convert.write_bytes(jcs(m_convert))

    certs, prev = [], "genesis"

    def make_step(step_id, klass, method, in_payload, out_payload, environment, evidence, pos):
        nonlocal prev
        in_c, in_salt = salted_commitment(in_payload)
        out_c, out_salt = salted_commitment(out_payload)
        (DISCLOSE / f"{step_id}-inputs.json").write_text(
            json.dumps({"payload": in_payload, "salt": in_salt}, indent=2)
        )
        (DISCLOSE / f"{step_id}-outputs.json").write_text(
            json.dumps({"payload": out_payload, "salt": out_salt}, indent=2)
        )
        cert = {
            "dec_version": "0.1",
            "subject": {"run_id": run_id, "step_id": step_id, "class": klass},
            "method": method,
            "inputs": {"commitment": in_c, "scheme": "salted-jcs-sha256"},
            "outputs": {"commitment": out_c, "scheme": "salted-jcs-sha256"},
            "environment": environment,
            "evidence": evidence,
            "chain": {"position": pos, "prev": prev},
            "issuer": issuer,
            "issued_at": now(),
        }
        sign(cert, key)
        prev = cert_digest(cert)
        certs.append(cert)
        (EX / f"step-{step_id}.dec.json").write_text(json.dumps(cert, indent=2, sort_keys=True))
        return cert

    # s1 — ND0 cargo load-margin calculation (replayable)
    payload_limit, current_load = 18600.0, 14288.0
    margin = payload_limit - current_load
    make_step(
        "s1", "ND0",
        {"ref": "methods/cargo-load-margin", "version": "2.3.1", "digest": sha(p_margin.read_bytes())},
        {"payload_limit": payload_limit, "current_load": current_load},
        {"margin": margin},
        {"image_digest": image, "runtime": "det-runtime/1.4"},
        {"type": "replay_recipe", "detail": {"runtime_constraints": "det-runtime-profile-1", "replay": "bit"}},
        1,
    )

    # s2 — ND2 constrained generation (attested, not certified)
    make_step(
        "s2", "ND2",
        {"ref": "prompts/load-limit-explainer", "version": "1.2.0", "digest": sha(b"prompt-template-v1.2.0")},
        {"margin": margin, "context": "cargo-loading"},
        {"explanation": "This leg can accept up to 4312 kg of additional cargo; the limit is the certified maximum payload minus the weight already loaded."},
        {
            "image_digest": image, "runtime": "agent-runtime/2.1",
            "model": {"id": "example-lm", "version": "2026-06", "params": {"temperature": 0.2, "top_p": 0.9, "max_tokens": 256}},
        },
        {
            "type": "conformance_report",
            "detail": {
                "contract": "ops-explainer.v1",
                "suite_digest": sha(b"golden-scenarios-v1"),
                "probes": {"runs": 5, "agreement": 0.97},
                "freshness": "2026-07-10",
            },
        },
        2,
    )

    # s3 — ND0 unit conversion (replayable)
    pounds = round(margin * 2.20462, 1)
    make_step(
        "s3", "ND0",
        {"ref": "methods/kg-to-lb", "version": "1.0.0", "digest": sha(p_convert.read_bytes())},
        {"kilograms": margin},
        {"pounds": pounds},
        {"image_digest": image, "runtime": "det-runtime/1.4"},
        {"type": "replay_recipe", "detail": {"runtime_constraints": "det-runtime-profile-1", "replay": "bit"}},
        3,
    )

    run_cert = {
        "dec_version": "0.1",
        "kind": "run",
        "subject": {"run_id": run_id},
        "manifest": {
            "agent_version": "ops-agent/0.9.0",
            "steps": [
                {"step_id": c["subject"]["step_id"], "class": c["subject"]["class"], "cert_digest": cert_digest(c)}
                for c in certs
            ],
        },
        "head": cert_digest(certs[-1]),
        "time_bounds": {"start": certs[0]["issued_at"], "end": certs[-1]["issued_at"]},
        "issuer": issuer,
        "issued_at": now(),
    }
    sign(run_cert, key)
    (EX / "run.dec.json").write_text(json.dumps(run_cert, indent=2, sort_keys=True))
    print(f"generated signed example run {run_id}: 3 step certificates + run certificate")


if __name__ == "__main__":
    main()
