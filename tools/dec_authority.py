#!/usr/bin/env python3
"""DEC reference issuing authority (spec/02-issuing-authority.md).

Responsibilities: key custody & lifecycle behind a provider interface, the
issuance-time policy gate (ND0 only for registry-listed det-runtime methods;
environment.model required for ND1-ND3; chain fields computed here), and
trust-bundle export for verifiers.

FileKeyProvider is DEVELOPMENT GRADE: private keys are 0600 files in a 0700
state directory and must never be committed (.gitignore covers *.key and
.dec-authority/). Production custody belongs in a KMS/HSM implementing the
same KeyProvider interface with Ed25519 signing.

CLI:
  dec_authority.py init         --dir .dec-authority --issuer-id operator.example
  dec_authority.py rotate       --dir .dec-authority
  dec_authority.py revoke       --dir .dec-authority --key-id k-2026-07
  dec_authority.py trust-bundle --dir .dec-authority [--out trust-bundle.json]
  dec_authority.py status       --dir .dec-authority
"""
import argparse
import base64
import copy
import hashlib
import json
import os
import pathlib
import secrets
import sys
from abc import ABC, abstractmethod
from datetime import datetime, timezone

from jsonschema import Draft202012Validator
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

ROOT = pathlib.Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "spec" / "schemas" / "dec.schema.json").read_text())
_VALIDATOR = Draft202012Validator(SCHEMA)
_PLACEHOLDER_SIG = {"alg": "Ed25519", "value": "AA=="}  # schema-shape only, replaced by real signature


# ---------- canonicalization helpers (shared vocabulary with verifier) ----------
def jcs(obj) -> bytes:
    """JCS-compatible subset (sorted keys, minimal separators, UTF-8). Production: full RFC 8785."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cert_digest(signed_cert: dict) -> str:
    return sha(jcs(signed_cert))


def salted_commitment(payload):
    salt = secrets.token_hex(16)
    return {"commitment": sha(salt.encode() + jcs(payload)), "scheme": "salted-jcs-sha256"}, salt


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PolicyError(Exception):
    """Raised when the issuance policy gate refuses to sign."""


# ---------- key custody ----------
class KeyProvider(ABC):
    @property
    @abstractmethod
    def key_id(self) -> str: ...

    @abstractmethod
    def sign(self, data: bytes) -> bytes: ...

    @abstractmethod
    def public_pem(self) -> str: ...


class FileKeyProvider(KeyProvider):
    """Development-grade custody: one Ed25519 private key file (0600)."""

    def __init__(self, key_path: pathlib.Path, key_id: str):
        self._key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        self._key_id = key_id

    @property
    def key_id(self) -> str:
        return self._key_id

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)

    def public_pem(self) -> str:
        return self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()


class AuthorityStore:
    """State directory: state.json + one <key_id>.key private file per key."""

    def __init__(self, directory: str | pathlib.Path):
        self.dir = pathlib.Path(directory)
        self.state_path = self.dir / "state.json"

    # -- lifecycle --
    def init(self, issuer_id: str) -> str:
        if self.state_path.exists():
            raise SystemExit(f"authority already initialized at {self.dir}")
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        kid = self._new_key(prefix_state={"issuer_id": issuer_id, "active_key_id": None, "keys": {}})
        return kid

    def rotate(self) -> str:
        state = self._load()
        old = state["active_key_id"]
        state["keys"][old]["status"] = "retired"
        state["keys"][old]["not_after"] = now_iso()
        self._save(state)
        return self._new_key()

    def revoke(self, key_id: str):
        state = self._load()
        if key_id not in state["keys"]:
            raise SystemExit(f"unknown key_id {key_id}")
        state["keys"][key_id]["status"] = "revoked"
        if state["active_key_id"] == key_id:
            state["active_key_id"] = None
        self._save(state)

    def provider(self) -> FileKeyProvider:
        state = self._load()
        kid = state["active_key_id"]
        if not kid:
            raise SystemExit("no active key (rotate to create one)")
        return FileKeyProvider(self.dir / f"{kid}.key", kid)

    @property
    def issuer_id(self) -> str:
        return self._load()["issuer_id"]

    def trust_bundle(self) -> dict:
        state = self._load()
        keys = []
        for kid, meta in sorted(state["keys"].items()):
            prov = FileKeyProvider(self.dir / f"{kid}.key", kid)
            entry = {
                "key_id": kid, "alg": "Ed25519",
                "public_key_pem": prov.public_pem(),
                "not_before": meta["not_before"], "status": meta["status"],
            }
            if meta.get("not_after"):
                entry["not_after"] = meta["not_after"]
            keys.append(entry)
        return {"format": "dec-trust/0.1", "issuer": {"id": state["issuer_id"]}, "keys": keys}

    # -- internals --
    def _new_key(self, prefix_state: dict | None = None) -> str:
        state = prefix_state if prefix_state is not None else self._load()
        base = datetime.now(timezone.utc).strftime("k-%Y-%m")
        kid, n = base, 2
        while kid in state["keys"]:
            kid, n = f"{base}-{n}", n + 1
        key = Ed25519PrivateKey.generate()
        key_path = self.dir / f"{kid}.key"
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        os.chmod(key_path, 0o600)
        state["keys"][kid] = {"status": "active", "not_before": now_iso()}
        state["active_key_id"] = kid
        self._save(state)
        return kid

    def _load(self) -> dict:
        return json.loads(self.state_path.read_text())

    def _save(self, state: dict):
        self.state_path.write_text(json.dumps(state, indent=2))


# ---------- the authority: policy gate + signing ----------
class Authority:
    def __init__(self, store: AuthorityStore, method_registry: dict | None = None):
        self.store = store
        self.registry = method_registry or {}
        self._chains: dict[str, tuple[int, str, list]] = {}  # run_id -> (position, prev_digest, [signed certs])

    # -- policy gate --
    def _gate(self, cert: dict):
        klass = cert["subject"]["class"]
        if klass in ("ND1", "ND2", "ND3") and "model" not in cert["environment"]:
            raise PolicyError(f"{klass} requires environment.model")
        if klass == "ND0":
            entry = self.registry.get(cert["method"]["digest"])
            if not entry or not str(entry.get("profile", "")).startswith("det-runtime"):
                raise PolicyError(
                    "ND0 refused: method digest not registered to a det-runtime profile "
                    f"({cert['method']['ref']}@{cert['method']['version']})"
                )
        probe = copy.deepcopy(cert)
        probe["signature"] = _PLACEHOLDER_SIG
        errs = sorted(_VALIDATOR.iter_errors(probe), key=lambda e: e.json_path)
        if errs:
            raise PolicyError(f"schema: {errs[0].json_path}: {errs[0].message[:120]}")

    def _sign(self, cert: dict) -> dict:
        prov = self.store.provider()
        cert["issuer"] = {"id": self.store.issuer_id, "key_id": prov.key_id}
        cert["issued_at"] = now_iso()
        self._gate(cert)
        sig = prov.sign(jcs({k: v for k, v in cert.items() if k != "signature"}))
        cert["signature"] = {"alg": "Ed25519", "value": base64.b64encode(sig).decode()}
        return cert

    # -- issuance API --
    def issue_step(self, run_id, step_id, klass, method, inputs_commitment,
                   outputs_commitment, environment, evidence) -> dict:
        position, prev, certs = self._chains.get(run_id, (1, "genesis", []))
        cert = {
            "dec_version": "0.1",
            "subject": {"run_id": run_id, "step_id": step_id, "class": klass},
            "method": method,
            "inputs": inputs_commitment, "outputs": outputs_commitment,
            "environment": environment, "evidence": evidence,
            "chain": {"position": position, "prev": prev},
        }
        self._sign(cert)
        self._chains[run_id] = (position + 1, cert_digest(cert), certs + [cert])
        return cert

    def issue_run(self, run_id, agent_version) -> dict:
        _, head, certs = self._chains[run_id]
        run = {
            "dec_version": "0.1", "kind": "run",
            "subject": {"run_id": run_id},
            "manifest": {"agent_version": agent_version, "steps": [
                {"step_id": c["subject"]["step_id"], "class": c["subject"]["class"],
                 "cert_digest": cert_digest(c)} for c in certs
            ]},
            "head": head,
            "time_bounds": {"start": certs[0]["issued_at"], "end": certs[-1]["issued_at"]},
        }
        prov = self.store.provider()
        run["issuer"] = {"id": self.store.issuer_id, "key_id": prov.key_id}
        run["issued_at"] = now_iso()
        probe = copy.deepcopy(run); probe["signature"] = _PLACEHOLDER_SIG
        errs = list(_VALIDATOR.iter_errors(probe))
        if errs:
            raise PolicyError(f"run schema: {errs[0].message[:120]}")
        sig = prov.sign(jcs({k: v for k, v in run.items() if k != "signature"}))
        run["signature"] = {"alg": "Ed25519", "value": base64.b64encode(sig).decode()}
        return run


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("init", "rotate", "revoke", "trust-bundle", "status"):
        s = sub.add_parser(name)
        s.add_argument("--dir", default=".dec-authority")
        if name == "init":
            s.add_argument("--issuer-id", required=True)
        if name == "revoke":
            s.add_argument("--key-id", required=True)
        if name == "trust-bundle":
            s.add_argument("--out")
    args = ap.parse_args()
    store = AuthorityStore(args.dir)
    if args.cmd == "init":
        kid = store.init(args.issuer_id)
        print(f"initialized issuer '{args.issuer_id}' at {args.dir}; active key {kid}")
    elif args.cmd == "rotate":
        print(f"rotated; active key {store.rotate()}")
    elif args.cmd == "revoke":
        store.revoke(args.key_id)
        print(f"revoked {args.key_id}")
    elif args.cmd == "trust-bundle":
        bundle = json.dumps(store.trust_bundle(), indent=2)
        (pathlib.Path(args.out).write_text(bundle) if args.out else print(bundle))
        if args.out:
            print(f"wrote {args.out}")
    elif args.cmd == "status":
        s = store._load()
        print(f"issuer {s['issuer_id']}; active {s['active_key_id']}")
        for kid, m in sorted(s["keys"].items()):
            print(f"  {kid}: {m['status']} (from {m['not_before']}" +
                  (f", until {m['not_after']})" if m.get("not_after") else ")"))


if __name__ == "__main__":
    sys.exit(main())
