#!/usr/bin/env python3
"""DEC reference issuing authority (spec/02-issuing-authority.md, v0.2).

Responsibilities: key custody & lifecycle behind a provider interface, the
issuance-time policy gate, and trust-bundle export for verifiers.

Policy gate (spec/02 "Policy gate at issuance"):
  2.  level rules — environment.model required for ND1-ND3; ND0 only for
      method digests registered to a det-runtime-* profile; chain fields are
      computed here, never accepted from the caller.
  2b. flow binding — a request carrying subject.flow resolves the declared
      flow from the configured flow registry (a directory of *.flow.yaml);
      refused with reason `flow-not-found` when the flow version or the step
      does not exist, or when the caller's step_id disagrees with flow.step.
  2c. method digest (binding B5) — a declared step with a method.digest
      requires equality; an ND0/ND1 request bound to a step that declares an
      ND0/ND1 class without a digest is refused (`method-digest`).
  2d. class rule — when the declared step carries nd_class, a requested class
      MORE deterministic than declared is refused (`class-upgrade`); a LESS
      deterministic class is accepted and a `class_downgrade` note
      {run_id, step_id, declared, issued, reason} is appended to the issuance
      log (issuance-log.jsonl in the state directory). A declared step with
      no nd_class is unconstrained by the declaration.
  2e. trace binding — trace_id is copied into subject.trace_id; run_id
      defaults to it unless the caller declared an explicit run id.
  2f. effect steps need authorization (revision 2026-10-11) — a step
      certificate for an effect step (declared effect: true, or effect=True
      from the adapter, or carrying an idempotency key) is refused unless the
      chain holds, for the same key and attempt, authorization evidence with
      decision allow whose intended_inputs equals the requested
      inputs.commitment (`effect-without-authorization`); a deny is chained
      as evidence and never authorizes. authorize_step() assembles the
      policy-decision record with chain fields computed here and signs it
      with the policy authority's key (a second key held by the same
      process: AuthorityStore.init_policy_authority(); published in the trust
      bundle as policy_authorities[]).
  2g. approvals (revision 2026-10-11) — before chaining a decision record
      that cites a human_approval (authorize_step(..., approval=<doc>)), the
      attestation must verify against a registered approver key that is not
      an issuing key (`sod-violation`, binding B11), commit to the same
      intended inputs (`approval-payload-mismatch`, binding B15) and be
      within its validity window (`authorization-expired`); the authority
      holds no method_correctness attestations, so that inequality is
      unchecked. AuthorityStore.register_approver() records the public half
      of an approver's own key for the bundle's approvers[].
  2h. grants and children (revision 2026-10-11) — task_grant is copied into
      subject.task_grant_commitment on step certificates, authorization and
      completion evidence; a value that differs from the run's (the first
      seen) — or a missing one once the run has one — is refused (`grant`,
      binding B13); children[] is copied from the request and aggregated
      into manifest.children[] at closure. Scope containment is the grant
      issuer's check, never this authority's.
  2k. claims (revision 2026-10-11) — claims[] is copied verbatim after schema
      validation; reference integrity is the verifier's step 1c.
  2j. hosted methods (revision 2026-10-11) — method.kind hosted: ND0 is
      refused outright; ND1 only when the configuration-record digest is
      entered in the method map with profile `hosted` and the evidence is
      configuration_record with replay none (`hosted-method`); ND2/ND3
      hosted generation is unconstrained by this gate.
  2i. completion and attempts (revision 2026-10-11) — complete_step() chains
      completion evidence (status completed | failed | unknown | reconciled)
      after an effect step's certificate; a certificate for attempt n+1 is
      refused unless attempt n's completion is failed | reconciled
      (`retry-without-reconciliation`), and an attempt beyond the declared
      attempts.max is refused (`attempts-exceeded`). Closure writes
      completion: {status: none, reason} for an effect step with no
      completion, or refuses (`completion-missing`).

Run closure copies flow_step into every bound manifest entry and the flow
identity / trace id into the run subject; it refuses when bound step
certificates disagree on either. As of revision 2026-10-11 closure also
writes, each independently and as reported by the runtime: `outcome` (a
declared outcome of the resolved flow, else refused `outcome-undeclared`),
`termination` with `terminated_at`, and per-step `via` (primary | on_fail).

Canonicalization is RFC 8785 via the `rfc8785` library (shared with the
verifier and the example generator).

FileKeyProvider is DEVELOPMENT GRADE: private keys are 0600 files in a 0700
state directory and must never be committed (.gitignore covers *.key and
.dec-authority/). Production custody belongs in a KMS/HSM implementing the
same KeyProvider interface with Ed25519 signing.

CLI:
  dec_authority.py init           --dir .dec-authority --issuer-id operator.example
  dec_authority.py rotate         --dir .dec-authority
  dec_authority.py revoke         --dir .dec-authority --key-id k-2026-07
  dec_authority.py register-flows --dir .dec-authority --id flows.operator.example --ref flows/ [--public-key-pem FILE]
  dec_authority.py init-policy-authority --dir .dec-authority --issuer-id policy.operator.example
  dec_authority.py register-approver --dir .dec-authority --id approver:a.example --key-id a-2026-10 --public-key-pem FILE
  dec_authority.py trust-bundle   --dir .dec-authority [--out trust-bundle.json]
  dec_authority.py status         --dir .dec-authority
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

import rfc8785
from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

try:
    import yaml
except ImportError:  # pragma: no cover - pyyaml is a declared dependency
    yaml = None

_HERE = pathlib.Path(__file__).resolve().parent
ROOT = _HERE.parent


def _schema_path(name: str) -> pathlib.Path:
    """Resolve a schema in both layouts: installed package (schemas/ beside
    this module) and repo checkout (tools/../spec/schemas/)."""
    for cand in (_HERE / "schemas" / name, ROOT / "spec" / "schemas" / name):
        if cand.exists():
            return cand
    raise SystemExit(f"schema not found: {name} (looked in package and repo layouts)")


SCHEMA = json.loads(_schema_path("dec.schema.json").read_text())
_VALIDATOR = Draft202012Validator(SCHEMA)
_PLACEHOLDER_SIG = {"alg": "Ed25519", "value": "AA=="}  # schema-shape only, replaced by real signature
DEC_VERSION = "0.2"
TRUST_FORMAT = "dec-trust/0.2"
ND_ORDER = {"ND0": 0, "ND1": 1, "ND2": 2, "ND3": 3}   # lower index = more deterministic
REPLAYABLE = ("ND0", "ND1")
TERMINATIONS = ("completed", "failed", "cancelled", "expired")
COMPLETION_STATUSES = ("completed", "failed", "unknown", "reconciled")
DEFAULT_OUTCOMES = ("allow", "block", "clarify", "review", "error")   # flow.spec default when spec.outcomes is absent


# ---------- canonicalization helpers (shared vocabulary with verifier) ----------
def jcs(obj) -> bytes:
    """RFC 8785 (JSON Canonicalization Scheme) bytes, via the rfc8785 library."""
    return rfc8785.dumps(obj)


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
    """Raised when the issuance policy gate refuses to sign. `reason` is the
    machine-readable refusal reason (nd0-unregistered | model-missing |
    flow-not-found | method-digest | class-upgrade | schema | run-binding |
    outcome-undeclared | retry-without-reconciliation | attempts-exceeded |
    completion-unmatched | completion-missing | hosted-method |
    effect-without-authorization | sod-violation | approval-payload-mismatch |
    authorization-expired | grant)."""

    def __init__(self, reason: str, detail: str):
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail


# ---------- flow registry (read-only input to the gate) ----------
def load_flow_registry(directory) -> dict:
    """Every *.flow.yaml under `directory`, indexed by (metadata.id,
    metadata.version) -> list of (path, doc). Duplicates are kept so a caller
    can refuse an ambiguous declaration. The documents are assumed to have
    passed the companion validator (flow.spec/v0.2, rules R1-R11); this loader
    does not re-validate them."""
    if yaml is None:
        raise SystemExit("pyyaml is required to read a flow registry (pip install pyyaml)")
    root = pathlib.Path(directory)
    if not root.is_dir():
        raise SystemExit(f"flow registry is not a directory: {root}")
    index: dict = {}
    for fp in sorted(root.rglob("*.flow.yaml")):
        doc = yaml.safe_load(fp.read_text())
        if not isinstance(doc, dict):
            continue
        meta = doc.get("metadata") or {}
        key = (meta.get("id"), str(meta.get("version")))
        index.setdefault(key, []).append((fp, doc))
    return index


def resolve_flow(registry: dict, flow_id: str, version: str):
    """-> (path, doc) or raise PolicyError(flow-not-found)."""
    matches = registry.get((flow_id, str(version)), [])
    if not matches:
        raise PolicyError("flow-not-found", f"flow {flow_id}@{version} is not in the flow registry")
    if len(matches) > 1:
        raise PolicyError("flow-not-found",
                          f"flow {flow_id}@{version} is declared in {len(matches)} registry files (ambiguous)")
    return matches[0]


def declared_step(flow_doc: dict, step_id: str):
    for s in (flow_doc.get("spec") or {}).get("steps") or []:
        if isinstance(s, dict) and s.get("id") == step_id:
            return s
    return None


def declared_outcomes(flow_doc: dict) -> list:
    """The flow's declared outcomes, or the companion validator's default set
    when `spec.outcomes` is absent (the default is never materialized)."""
    outcomes = (flow_doc.get("spec") or {}).get("outcomes")
    return list(outcomes) if isinstance(outcomes, list) and outcomes else list(DEFAULT_OUTCOMES)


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


class MemoryKeyProvider(KeyProvider):
    """An Ed25519 key held in memory — for an approver's own key in the
    example generator and the tests (an approver signs with a key the
    operator never holds; the trust bundle carries only its public half).
    Never for an issuing authority."""

    def __init__(self, key_id: str, key=None):
        self._key = key or Ed25519PrivateKey.generate()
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


def sign_approval(provider: KeyProvider, approver_id: str, intended_action: dict, not_before: str, not_after: str,
                  subject: dict | None = None) -> dict:
    """Build and sign a `human_approval` attestation with the approver's own
    key (spec/01 "Human approval"): the claim that approver A approved the
    intended action with commitment C, valid from/until. Not a chain member;
    referenced by its sign-then-digest sha256 (cert_digest) from
    authorization evidence."""
    doc = {"dec_version": DEC_VERSION, "kind": "attestation", "type": "human_approval",
           "intended_action": intended_action,
           "validity": {"not_before": not_before, "not_after": not_after},
           "issuer": {"id": approver_id, "key_id": provider.key_id}, "issued_at": now_iso()}
    if subject:
        doc["subject"] = subject
    sig = provider.sign(jcs(doc))
    doc["signature"] = {"alg": "Ed25519", "value": base64.b64encode(sig).decode()}
    return doc


class AuthorityStore:
    """State directory: state.json + one <key_id>.key private file per key
    + issuance-log.jsonl (append-only issuance log)."""

    def __init__(self, directory):
        self.dir = pathlib.Path(directory)
        self.state_path = self.dir / "state.json"
        self.log_path = self.dir / "issuance-log.jsonl"

    # -- lifecycle --
    def init(self, issuer_id: str) -> str:
        if self.state_path.exists():
            raise SystemExit(f"authority already initialized at {self.dir}")
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        kid = self._new_key(prefix_state={"issuer_id": issuer_id, "active_key_id": None,
                                          "keys": {}, "flow_registries": []})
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

    def register_flow_registry(self, registry_id: str, ref: str, public_key_pem: str | None = None):
        """Record a flow registry for the trust bundle's flow_registries[]
        (dec-trust/0.2). `ref` is a repo-root-relative path or a URL; the
        optional key is the slot for the (unspecified in v0.2) registry
        countersignature."""
        state = self._load()
        entry = {"id": registry_id, "ref": ref}
        if public_key_pem:
            entry["public_key_pem"] = public_key_pem
        regs = [r for r in state.get("flow_registries", []) if r["id"] != registry_id]
        regs.append(entry)
        state["flow_registries"] = regs
        self._save(state)

    def provider(self) -> FileKeyProvider:
        state = self._load()
        kid = state["active_key_id"]
        if not kid:
            raise SystemExit("no active key (rotate to create one)")
        return FileKeyProvider(self.dir / f"{kid}.key", kid)

    # -- policy authority (revision 2026-10-11): a second key held by the same process in the reference --
    def init_policy_authority(self, issuer_id: str) -> str:
        """Create the policy authority's signing key (`p-YYYY-MM[-n].key`,
        published in the trust bundle's policy_authorities[]). In a separated
        deployment the authority forwards unsigned records to the policy
        authority instead; the trust-bundle entry is the same."""
        state = self._load()
        pa = state.setdefault("policy_authority", {"id": issuer_id, "active_key_id": None, "keys": {}})
        pa["id"] = issuer_id
        base = datetime.now(timezone.utc).strftime("p-%Y-%m")
        kid, n = base, 2
        while kid in pa["keys"] or kid in state["keys"]:
            kid, n = f"{base}-{n}", n + 1
        self._write_key(kid)
        pa["keys"][kid] = {"status": "active", "not_before": now_iso()}
        pa["active_key_id"] = kid
        self._save(state)
        return kid

    def policy_provider(self) -> FileKeyProvider:
        state = self._load()
        pa = state.get("policy_authority") or {}
        kid = pa.get("active_key_id")
        if not kid:
            raise SystemExit("no policy authority key (init_policy_authority first)")
        return FileKeyProvider(self.dir / f"{kid}.key", kid)

    @property
    def policy_issuer_id(self) -> str:
        pa = self._load().get("policy_authority") or {}
        if not pa.get("id"):
            raise SystemExit("no policy authority configured")
        return pa["id"]

    # -- approvers (revision 2026-10-11): the public half of each approver's own key --
    def register_approver(self, approver_id: str, key_id: str, public_key_pem: str, not_before: str | None = None):
        """Record an approver's key for the trust bundle's approvers[] (the
        private key stays with the approver). The class is disjoint from
        keys[] by key id, which is what makes B11 checkable."""
        state = self._load()
        if key_id in state["keys"] or key_id in ((state.get("policy_authority") or {}).get("keys") or {}):
            raise SystemExit(f"approver key id {key_id} collides with an issuing key (classes are disjoint by key id)")
        approvers = [a for a in state.get("approvers", []) if (a["id"], a["key_id"]) != (approver_id, key_id)]
        approvers.append({"id": approver_id, "key_id": key_id, "alg": "Ed25519", "public_key_pem": public_key_pem,
                          "not_before": not_before or now_iso(), "status": "active"})
        state["approvers"] = approvers
        self._save(state)

    def approvers(self) -> list:
        return copy.deepcopy(self._load().get("approvers", []))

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
        bundle = {"format": TRUST_FORMAT, "issuer": {"id": state["issuer_id"]}, "keys": keys}
        if state.get("flow_registries"):
            bundle["flow_registries"] = copy.deepcopy(state["flow_registries"])
        if state.get("approvers"):
            bundle["approvers"] = copy.deepcopy(state["approvers"])
        pa = state.get("policy_authority")
        if pa and pa.get("keys"):
            bundle["policy_authorities"] = []
            for kid, meta in sorted(pa["keys"].items()):
                prov = FileKeyProvider(self.dir / f"{kid}.key", kid)
                entry = {"id": pa["id"], "key_id": kid, "alg": "Ed25519", "public_key_pem": prov.public_pem(),
                         "not_before": meta["not_before"], "status": meta["status"]}
                if meta.get("not_after"):
                    entry["not_after"] = meta["not_after"]
                bundle["policy_authorities"].append(entry)
        return bundle

    # -- issuance log --
    def log(self, event: str, **fields):
        rec = {"at": now_iso(), "event": event, **fields}
        with self.log_path.open("a") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        return rec

    def log_entries(self) -> list:
        if not self.log_path.exists():
            return []
        return [json.loads(line) for line in self.log_path.read_text().splitlines() if line.strip()]

    # -- internals --
    def _write_key(self, kid: str):
        key = Ed25519PrivateKey.generate()
        key_path = self.dir / f"{kid}.key"
        key_path.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ))
        os.chmod(key_path, 0o600)

    def _new_key(self, prefix_state: dict | None = None) -> str:
        state = prefix_state if prefix_state is not None else self._load()
        base = datetime.now(timezone.utc).strftime("k-%Y-%m")
        kid, n = base, 2
        while kid in state["keys"]:
            kid, n = f"{base}-{n}", n + 1
        self._write_key(kid)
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
    def __init__(self, store: AuthorityStore, method_registry: dict | None = None,
                 flow_registry=None, policy_provider=None, policy_issuer_id=None):
        """`method_registry`: {"sha256:<digest>": {"profile": ..., "ref": ...}}.
        `flow_registry`: a directory of *.flow.yaml, or an index already built
        by load_flow_registry(), or None (then every bound request is refused
        flow-not-found, so the runtime can re-issue it unbound).
        `policy_provider` / `policy_issuer_id` (revision 2026-10-11): the key
        that signs authorization evidence — by default the store's policy
        authority key (a second key held by the same process); a separated
        policy authority supplies a KeyProvider that forwards for signature."""
        self.store = store
        self.registry = method_registry or {}
        if flow_registry is None or isinstance(flow_registry, dict):
            self.flows = flow_registry
        else:
            self.flows = load_flow_registry(flow_registry)
        self._policy_provider, self._policy_issuer_id = policy_provider, policy_issuer_id
        # run_id -> (next position, prev digest, [signed chain members of every kind])
        self._chains: dict = {}
        self._grants: dict = {}          # run_id -> task_grant_commitment (the first one seen; B13)

    def _policy(self):
        prov = self._policy_provider or self.store.policy_provider()
        return prov, self._policy_issuer_id or self.store.policy_issuer_id

    # -- policy gate: level rules + schema (spec/02 item 2) --
    def _gate(self, cert: dict):
        if "kind" not in cert:                       # level rules apply to step certificates
            klass = cert["subject"]["class"]
            if klass in ("ND1", "ND2", "ND3") and "model" not in cert["environment"]:
                raise PolicyError("model-missing", f"{klass} requires environment.model")
            hosted = cert["method"].get("kind", "artifact") == "hosted"
            if hosted:                                                                      # 2j
                if klass == "ND0":
                    raise PolicyError("hosted-method", "ND0 refused for method.kind hosted: ND0 claims replay and a "
                                      "hosted method is not replayable (declare ND1, or an artifact method)")
                if klass == "ND1":
                    entry = self.registry.get(cert["method"]["digest"])
                    if not entry or entry.get("profile") != "hosted":
                        raise PolicyError("hosted-method", "ND1 hosted refused: the configuration-record digest is not "
                                          f"entered beside the registered methods with profile hosted "
                                          f"({cert['method']['ref']}@{cert['method']['version']})")
                    if cert["evidence"].get("type") != "configuration_record" \
                            or (cert["evidence"].get("detail") or {}).get("replay") != "none":
                        raise PolicyError("hosted-method", "ND1 hosted requires evidence.type configuration_record "
                                          "with detail.replay 'none' (never a replay claim)")
            if klass == "ND0":
                entry = self.registry.get(cert["method"]["digest"])
                if not entry or not str(entry.get("profile", "")).startswith("det-runtime"):
                    raise PolicyError(
                        "nd0-unregistered",
                        "ND0 refused: method digest not registered to a det-runtime profile "
                        f"({cert['method']['ref']}@{cert['method']['version']})")
        probe = copy.deepcopy(cert)
        probe["signature"] = _PLACEHOLDER_SIG
        errs = list(_VALIDATOR.iter_errors(probe))
        if errs:
            e = best_match(errs)
            raise PolicyError("schema", f"{e.json_path}: {e.message[:120]}")

    # -- policy gate: flow binding (spec/02 items 2b-2d) --
    def _gate_flow(self, run_id, step_id, klass, method, flow):
        """Returns (declared step, declaration record) and the class-downgrade
        note (or None). Raises PolicyError on refusal."""
        for k in ("id", "version", "step"):
            if not flow.get(k):
                raise PolicyError("flow-not-found", f"subject.flow is missing '{k}'")
        if step_id is not None and step_id != flow["step"]:
            raise PolicyError("flow-not-found",
                              f"caller step_id '{step_id}' != subject.flow.step '{flow['step']}'")
        if self.flows is None:
            raise PolicyError("flow-not-found", "no flow registry configured (issue the step unbound)")
        path, doc = resolve_flow(self.flows, flow["id"], flow["version"])          # 2b
        step = declared_step(doc, flow["step"])
        if step is None:
            raise PolicyError("flow-not-found",
                              f"flow {flow['id']}@{flow['version']} declares no step '{flow['step']}'")
        declaration = {"path": str(path), "sha256": sha(path.read_bytes())}
        declared_method = step.get("method") if isinstance(step.get("method"), dict) else {}
        declared_digest = declared_method.get("digest")
        declared_class = step.get("nd_class")
        if declared_digest:                                                        # 2c (B5)
            if method["digest"] != declared_digest:
                raise PolicyError("method-digest",
                                  f"method.digest {method['digest'][:19]}… != declared "
                                  f"{declared_digest[:19]}… for {flow['id']}@{flow['version']}/{flow['step']}")
        elif klass in REPLAYABLE and declared_class in REPLAYABLE:
            raise PolicyError("method-digest",
                              f"declared step {flow['step']} claims {declared_class} but carries no "
                              "method.digest to bind to (the flow fails the companion validator's DG10)")
        downgrade = None
        if declared_class:                                                         # 2d
            if ND_ORDER[klass] < ND_ORDER[declared_class]:
                raise PolicyError("class-upgrade",
                                  f"requested class {klass} is more deterministic than declared "
                                  f"{declared_class} for {flow['id']}@{flow['version']}/{flow['step']}")
            if ND_ORDER[klass] > ND_ORDER[declared_class]:
                downgrade = {"run_id": run_id, "step_id": flow["step"],
                             "declared": declared_class, "issued": klass}
        return step, declaration, downgrade

    def _sign(self, cert: dict, provider=None, issuer_id=None) -> dict:
        prov = provider or self.store.provider()
        cert["issuer"] = {"id": issuer_id or self.store.issuer_id, "key_id": prov.key_id}
        cert["issued_at"] = now_iso()
        self._gate(cert)
        sig = prov.sign(jcs({k: v for k, v in cert.items() if k != "signature"}))
        cert["signature"] = {"alg": "Ed25519", "value": base64.b64encode(sig).decode()}
        return cert

    # -- policy gate: grants and children (spec/02 item 2h) --
    def _gate_grant(self, run_id, subject: dict, task_grant):
        """Copy task_grant_commitment into the subject; the run's grant is the
        first one seen; a differing (or, once the run has one, missing) value
        is refused with reason `grant` (binding B13). The authority never
        sees grant contents and does not check scope containment."""
        current = self._grants.get(run_id)
        if task_grant is not None:
            subject["task_grant_commitment"] = task_grant
            if current is None:
                self._grants[run_id] = task_grant
            elif task_grant != current:
                raise PolicyError("grant", f"task_grant_commitment {task_grant[:19]}… differs from the run's "
                                  f"{current[:19]}… (binding B13: one grant per run)")
        elif current is not None:
            raise PolicyError("grant", f"the run executes under grant {current[:19]}… but this request carries none "
                              "(binding B13: every step certificate and authorization evidence carries it)")

    # -- policy gate: effect steps need authorization (spec/02 item 2f) --
    def _gate_authorization(self, run_id, subject: dict, inputs_commitment: dict):
        sid, key, attempt = self._ident({"subject": subject})
        records = [m for m in self._members(run_id) if m.get("kind") == "authorization"
                   and (self._ident(m) == (sid, key, attempt) if key else m["subject"]["step_id"] == sid)]
        if not records:
            raise PolicyError("effect-without-authorization",
                              f"effect step {sid}" + (f" attempt {attempt}" if attempt else "") +
                              " has no authorization evidence in the chain (authorize_step first)")
        rec = records[-1]                                   # the nearest preceding decision for this action
        if rec["decision"]["decision"] != "allow":
            raise PolicyError("effect-without-authorization",
                              f"the latest decision for {sid} is deny"
                              + (f" ({rec['decision'].get('reason')})" if rec["decision"].get("reason") else "")
                              + "; a deny is evidence and never authorizes")
        if rec["intended_inputs"]["commitment"] != inputs_commitment["commitment"]:
            raise PolicyError("effect-without-authorization",
                              f"the allow for {sid} commits to intended inputs "
                              f"{rec['intended_inputs']['commitment'][:19]}… but the step's inputs.commitment is "
                              f"{inputs_commitment['commitment'][:19]}… (the action changed after the decision)")

    # -- issuance API (spec/01 Adapters: the v0.1 call shape remains valid) --
    # -- chain state helpers (members of every kind, in chain order) --
    def _members(self, run_id) -> list:
        return self._chains.get(run_id, (1, "genesis", []))[2]

    def _append(self, run_id, member: dict) -> str:
        position, prev, members = self._chains.get(run_id, (1, "genesis", []))
        digest = cert_digest(member)
        self._chains[run_id] = (position + 1, digest, members + [member])
        return digest

    @staticmethod
    def _ident(member: dict) -> tuple:
        s = member["subject"]
        return s["step_id"], s.get("idempotency_key_commitment"), s.get("attempt_id")

    def _effect_subject(self, subject: dict, effect, idempotency_key, attempt, declared_step):
        """Copy the effect-step fields into a subject (revision 2026-10-11,
        spec/01 Subject block): returns (is_effect, attempts.max | None)."""
        is_effect = bool(effect) or bool(declared_step and declared_step.get("effect") is True) \
            or idempotency_key is not None
        if idempotency_key is not None:
            subject["idempotency_key_commitment"] = idempotency_key
            subject["attempt_id"] = 1 if attempt is None else int(attempt)
        elif attempt not in (None, 1):
            raise PolicyError("schema", "attempt requires idempotency_key (present iff the key is)")
        attempts = declared_step.get("attempts") if declared_step and isinstance(declared_step.get("attempts"), dict) else None
        return is_effect, (attempts.get("max") if attempts else None)

    # -- policy gate: completion and attempts (spec/02 item 2i) --
    def _gate_attempts(self, run_id, subject: dict, attempts_max):
        sid, key, attempt = self._ident({"subject": subject})
        if attempt is None:
            return
        if isinstance(attempts_max, int) and attempt > attempts_max:
            raise PolicyError("attempts-exceeded",
                              f"attempt {attempt} of {sid} exceeds the declared attempts.max {attempts_max} "
                              "(the runtime follows the declared on_exceed)")
        if attempt > 1:
            prior = [m for m in self._members(run_id) if m.get("kind") == "completion"
                     and self._ident(m) == (sid, key, attempt - 1)]
            if not any(m["status"] in ("failed", "reconciled") for m in prior):
                seen = ", ".join(sorted({m["status"] for m in prior})) or "none"
                raise PolicyError("retry-without-reconciliation",
                                  f"attempt {attempt} of {sid} needs attempt {attempt - 1}'s completion with status "
                                  f"failed | reconciled in the chain (binding B17; seen: {seen})")

    # -- issuance API (spec/01 Adapters: the v0.1 call shape remains valid) --
    def issue_step(self, run_id, step_id, klass, method, inputs_commitment,
                   outputs_commitment, environment, evidence, *,
                   flow=None, trace_id=None, reason=None,
                   effect=None, idempotency_key=None, attempt=None, claims=None,
                   task_grant=None, children=None) -> dict:
        """`flow={id, version, step}` and `trace_id` are the v0.2 optional
        bindings. With `flow`, `step_id` may be None (set from flow.step) and
        must otherwise equal it. With `trace_id`, `run_id` may be None (then
        run_id = trace_id); a run_id that differs is an explicit run id and
        both are recorded. `reason` is recorded with a class_downgrade note.
        Revision 2026-10-11, each optional: `effect=True` marks an effect step
        (also inferred from the declared step's `effect: true`);
        `idempotency_key` (a commitment) and `attempt` (default 1) are the
        effect-step subject fields; gate 2i refuses attempt n+1 unless
        attempt n's completion is failed | reconciled, and an attempt beyond
        the declared attempts.max. `claims` (the claims manifest, a list) is
        copied verbatim after schema validation (gate 2k): reference
        integrity is the verifier's check, by design. `task_grant` (a
        digest) is copied into subject.task_grant_commitment and must agree
        across the run (gate 2h, reason `grant`); `children` ([{run_id,
        task_grant_commitment}]) names the child runs this step spawned and
        is aggregated into the manifest at closure."""
        if trace_id is not None and run_id is None:
            run_id = trace_id                                                      # 2e
        if run_id is None:
            raise PolicyError("schema", "run_id is required (or pass trace_id)")
        subject = {"run_id": run_id, "step_id": step_id, "class": klass}
        declaration = downgrade = declared = None
        try:
            if flow is not None:
                declared, declaration, downgrade = self._gate_flow(run_id, step_id, klass, method, flow)   # 2b-2d
                subject["step_id"] = flow["step"]
                subject["flow"] = {"id": flow["id"], "version": str(flow["version"]), "step": flow["step"]}
            if trace_id is not None:
                subject["trace_id"] = trace_id                                                     # 2e
            self._gate_grant(run_id, subject, task_grant)                                          # 2h
            is_effect, attempts_max = self._effect_subject(subject, effect, idempotency_key, attempt, declared)
            if is_effect:
                self._gate_authorization(run_id, subject, inputs_commitment)                       # 2f
                self._gate_attempts(run_id, subject, attempts_max)                                  # 2i
            position, prev, _ = self._chains.get(run_id, (1, "genesis", []))
            cert = {
                "dec_version": DEC_VERSION,
                "subject": subject,
                "method": method,
                "inputs": inputs_commitment, "outputs": outputs_commitment,
                "environment": environment, "evidence": evidence,
                "chain": {"position": position, "prev": prev},
            }
            if claims is not None:
                cert["claims"] = copy.deepcopy(list(claims))                                        # 2k
            if children is not None:
                cert["children"] = copy.deepcopy(list(children))                                   # 2h
            self._sign(cert)                                                                       # 2, schema
        except PolicyError as e:
            self.store.log("refused", run_id=run_id, step_id=subject["step_id"], reason=e.reason,
                           detail=e.detail)
            raise
        digest = self._append(run_id, cert)
        rec = {"run_id": run_id, "step_id": subject["step_id"], "class": klass,
               "position": position, "cert_digest": digest}
        if flow is not None:
            rec["flow"] = subject["flow"]
            rec["declaration"] = declaration
        if "idempotency_key_commitment" in subject:
            rec["attempt_id"] = subject["attempt_id"]
        if children:
            rec["children"] = [c["run_id"] for c in children]
        self.store.log("issued", **rec)
        if downgrade is not None:
            downgrade["reason"] = reason or "issued class is less deterministic than declared"
            self.store.log("class_downgrade", **downgrade)
        return cert

    # -- policy gate: approvals cited by a decision record (spec/02 item 2g) --
    def _gate_approval(self, approval: dict, intended_inputs: dict):
        """B11 and B15 before chaining a record with approval_ref: the
        attestation validates, verifies against a registered approver key
        whose id is not an issuing key (the step certificate's or the policy
        authority's — any `method_correctness` attester is unchecked: the
        authority holds none), its intended-action commitment equals the
        requested intended inputs, and its validity window contains now. An
        approval is validated as an input; never accepted in place of a
        decision."""
        probe = copy.deepcopy(approval)
        errs = list(_VALIDATOR.iter_errors(probe))
        if errs or approval.get("kind") != "attestation" or approval.get("type") != "human_approval":
            e = best_match(errs) if errs else None
            raise PolicyError("schema", "approval_ref must name a human_approval attestation"
                              + (f" ({e.json_path}: {e.message[:80]})" if e else ""))
        state = self.store._load()
        kid = approval["issuer"]["key_id"]
        issuing = set(state["keys"]) | set(((state.get("policy_authority") or {}).get("keys") or {}))
        if kid in issuing:
            raise PolicyError("sod-violation", f"approval signed with issuing key {kid}: an approver key is never the key "
                              "that issues the step certificate or the decision record (binding B11)")
        entry = next((a for a in state.get("approvers", []) if (a["id"], a["key_id"]) == (approval["issuer"]["id"], kid)), None)
        if entry is None or entry.get("status") == "revoked":
            raise PolicyError("sod-violation", f"approval key {approval['issuer']['id']}/{kid} is not a registered approver")
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        from cryptography.exceptions import InvalidSignature
        try:
            load_pem_public_key(entry["public_key_pem"].encode()).verify(
                base64.b64decode(approval["signature"]["value"]), jcs({k: v for k, v in approval.items() if k != "signature"}))
        except (InvalidSignature, ValueError):
            raise PolicyError("sod-violation", f"approval signature does not verify against approver key {kid}")
        if approval["intended_action"]["commitment"] != intended_inputs["commitment"]:
            raise PolicyError("approval-payload-mismatch",
                              f"approval commits to intended action {approval['intended_action']['commitment'][:19]}… but "
                              f"the requested intended inputs are {intended_inputs['commitment'][:19]}… (binding B15: a "
                              "changed input requires a new approval)")
        now = now_iso()
        v = approval["validity"]
        if not (v["not_before"] <= now <= v["not_after"]):
            raise PolicyError("authorization-expired", f"approval validity {v['not_before']}..{v['not_after']} excludes {now}")

    def authorize_step(self, run_id, step_id, *, decision, policy_version, intended_inputs, decision_id=None,
                       as_of=None, reason=None, limits=None, expiry=None, approval=None,
                       flow=None, trace_id=None, idempotency_key=None, attempt=None, task_grant=None) -> dict:
        """Chain authorization evidence (kind: authorization) — the
        policy-decision record — before an effect step. The record is
        assembled here (chain fields computed by this authority, as for every
        member) and signed by the policy authority's key. `intended_inputs`
        is the commitment the step certificate's inputs.commitment must
        equal; `decision` is allow | deny (a deny is chained as evidence and
        never authorizes); `policy_version` is the digest of the policy
        artifact consulted; `as_of` defaults to now. The authority records
        that a decision was obtained and what it was; it neither makes the
        decision nor records how it was made."""
        if trace_id is not None and run_id is None:
            run_id = trace_id
        if run_id is None:
            raise PolicyError("schema", "run_id is required (or pass trace_id)")
        subject = {"run_id": run_id, "step_id": step_id}
        try:
            if flow is not None:
                if step_id is not None and step_id != flow["step"]:
                    raise PolicyError("flow-not-found", f"caller step_id '{step_id}' != subject.flow.step '{flow['step']}'")
                subject["step_id"] = flow["step"]
                subject["flow"] = {"id": flow["id"], "version": str(flow["version"]), "step": flow["step"]}
            if subject["step_id"] is None:
                raise PolicyError("schema", "step_id is required (or pass flow)")
            if trace_id is not None:
                subject["trace_id"] = trace_id
            self._gate_grant(run_id, subject, task_grant)                                          # 2h
            self._effect_subject(subject, True, idempotency_key, attempt, None)
            record = {"decision_id": decision_id or ("d-" + secrets.token_hex(6)), "decision": decision,
                      "policy_version": policy_version, "as_of": as_of or now_iso()}
            if reason is not None:
                record["reason"] = reason
            if limits is not None:
                record["limits"] = limits
            if expiry is not None:
                record["expiry"] = expiry
            if approval is not None:
                self._gate_approval(approval, intended_inputs)                                   # 2g
                record["approval_ref"] = cert_digest(approval)
            position, prev, _ = self._chains.get(run_id, (1, "genesis", []))
            member = {"dec_version": DEC_VERSION, "kind": "authorization", "subject": subject,
                      "decision": record, "intended_inputs": intended_inputs,
                      "chain": {"position": position, "prev": prev}}
            prov, pid = self._policy()
            self._sign(member, prov, pid)
        except PolicyError as e:
            self.store.log("refused", run_id=run_id, step_id=subject["step_id"], reason=e.reason, detail=e.detail)
            raise
        digest = self._append(run_id, member)
        self.store.log("authorized", run_id=run_id, step_id=subject["step_id"], decision=decision,
                       decision_id=record["decision_id"], position=position, cert_digest=digest,
                       **({"attempt_id": subject["attempt_id"]} if "attempt_id" in subject else {}))
        return member

    def complete_step(self, run_id, step_id, *, status, outputs_commitment, external_ref=None,
                      flow=None, trace_id=None, idempotency_key=None, attempt=None, task_grant=None) -> dict:
        """Issue completion evidence (kind: completion) after an effect step,
        from the hosting component's report (`status` completed | failed |
        unknown) or, on a later query by the same idempotency key, the
        external system's answer (`reconciled`). Chained like a step
        certificate and signed by this authority's key; the step certificate
        for the same (step, key, attempt) must precede it in the chain."""
        if trace_id is not None and run_id is None:
            run_id = trace_id
        if run_id is None:
            raise PolicyError("schema", "run_id is required (or pass trace_id)")
        subject = {"run_id": run_id, "step_id": step_id}
        try:
            if flow is not None:
                if step_id is not None and step_id != flow["step"]:
                    raise PolicyError("flow-not-found", f"caller step_id '{step_id}' != subject.flow.step '{flow['step']}'")
                subject["step_id"] = flow["step"]
                subject["flow"] = {"id": flow["id"], "version": str(flow["version"]), "step": flow["step"]}
            if subject["step_id"] is None:
                raise PolicyError("schema", "step_id is required (or pass flow)")
            if trace_id is not None:
                subject["trace_id"] = trace_id
            if task_grant is not None or run_id in self._grants:
                self._gate_grant(run_id, subject, task_grant)                                      # 2h
            self._effect_subject(subject, True, idempotency_key, attempt, None)
            if status not in COMPLETION_STATUSES:
                raise PolicyError("schema", f"completion status must be one of {COMPLETION_STATUSES}, not {status!r}")
            ident = self._ident({"subject": subject})
            if not any("kind" not in m and self._ident(m) == ident for m in self._members(run_id)):
                raise PolicyError("completion-unmatched",
                                  f"no step certificate for {ident[0]}"
                                  + (f" attempt {ident[2]}" if ident[2] else "") + " precedes this completion in the chain")
            position, prev, _ = self._chains.get(run_id, (1, "genesis", []))
            member = {"dec_version": DEC_VERSION, "kind": "completion", "subject": subject,
                      "status": status, "outputs": outputs_commitment,
                      "chain": {"position": position, "prev": prev}}
            if external_ref is not None:
                member["external_ref_commitment"] = external_ref
            self._sign(member)
        except PolicyError as e:
            self.store.log("refused", run_id=run_id, step_id=subject["step_id"], reason=e.reason, detail=e.detail)
            raise
        digest = self._append(run_id, member)
        self.store.log("completed", run_id=run_id, step_id=subject["step_id"], status=status, position=position,
                       cert_digest=digest, **({"attempt_id": subject["attempt_id"]} if "attempt_id" in subject else {}))
        return member

    def issue_run(self, run_id, agent_version, *, outcome=None, termination=None, terminated_at=None,
                  via=None, completion_none=None) -> dict:
        """Close the run. Revision 2026-10-11 keyword arguments, each optional
        and reported by the runtime: `outcome` (must be a declared outcome of
        the resolved flow for a flow-bound run — else refused
        `outcome-undeclared`), `termination` (completed | failed | cancelled |
        expired; `terminated_at` is written beside it, from the runtime's
        report or this authority's clock), `via` ({step_id: primary |
        on_fail}, or a list per occurrence of a repeated step; when a dict
        is given every manifest entry carries `via`, defaulting to primary);
        `completion_none` ({step_id: reason}) for
        every effect step whose chain has no completion evidence — closure
        is refused (`completion-missing`) when such a step has no reason, so
        the run is never closed silently over a missing completion. The
        authority records what the runtime reports; it does not judge
        whether degrading or stopping was right."""
        _, head, members = self._chains[run_id]
        certs = [m for m in members if "kind" not in m]              # manifest.steps[] lists step certificates only
        subject = {"run_id": run_id}
        # the run's flow binding comes from every member that carries one (erratum 2026-11-05: a run whose only
        # members are authorization evidence — its first effect step was denied — closes with an empty manifest
        # and is still bound to the flow those members name)
        bound = [c for c in members if "flow" in c["subject"]]
        resolved = None
        if bound:
            flows = {(c["subject"]["flow"]["id"], c["subject"]["flow"]["version"]) for c in bound}
            if len(flows) != 1:
                raise PolicyError("run-binding", "bound step certificates disagree on the flow: "
                                  + ", ".join(f"{i}@{v}" for i, v in sorted(flows)))
            fid, fver = next(iter(flows))
            subject["flow"] = {"id": fid, "version": fver}
            if self.flows is not None and self.flows.get((fid, fver)) and len(self.flows[(fid, fver)]) == 1:
                resolved = self.flows[(fid, fver)][0][1]
        traces = {c["subject"].get("trace_id") for c in certs if c["subject"].get("trace_id")}
        if len(traces) > 1:
            raise PolicyError("run-binding", "step certificates disagree on trace_id: " + ", ".join(sorted(traces)))
        if traces:
            subject["trace_id"] = next(iter(traces))
        manifest = {"agent_version": agent_version}
        if outcome is not None:
            if resolved is not None:
                allowed = declared_outcomes(resolved)
                if outcome not in allowed:
                    raise PolicyError("outcome-undeclared",
                                      f"outcome '{outcome}' is not a declared outcome of "
                                      f"{subject['flow']['id']}@{subject['flow']['version']} ({', '.join(allowed)})")
            manifest["outcome"] = outcome
        if termination is not None:
            if termination not in TERMINATIONS:
                raise PolicyError("schema", f"termination must be one of {TERMINATIONS}, not {termination!r}")
            manifest["termination"] = termination
            manifest["terminated_at"] = terminated_at or now_iso()
        if via is not None:
            bad = {k: v for k, v in via.items()
                   if not (v in ("primary", "on_fail") or (isinstance(v, list) and all(x in ("primary", "on_fail") for x in v)))}
            if bad:
                raise PolicyError("schema", f"via must map step ids to primary | on_fail (or a list per occurrence): {bad}")
        seen_via: dict = {}
        children = [ch for c in certs for ch in c.get("children", [])]            # 2h: aggregated from the spawning steps
        if children:
            manifest["children"] = children
        completions = [m for m in members if m.get("kind") == "completion"]
        steps = []
        for c in certs:
            entry = {"step_id": c["subject"]["step_id"], "class": c["subject"]["class"],
                     "cert_digest": cert_digest(c)}
            if "flow" in c["subject"]:
                entry["flow_step"] = c["subject"]["flow"]["step"]
            if via is not None:
                v = via.get(c["subject"]["step_id"], "primary")
                if isinstance(v, list):                                    # per occurrence of a repeated step, in chain order
                    n = seen_via.get(c["subject"]["step_id"], 0)
                    seen_via[c["subject"]["step_id"]] = n + 1
                    v = v[n] if n < len(v) else "primary"
                entry["via"] = v
            if "idempotency_key_commitment" in c["subject"]:               # an effect step: B10's explicit alternative
                ident = self._ident(c)
                if not any(self._ident(m) == ident and m["chain"]["position"] > c["chain"]["position"] for m in completions):
                    reason = (completion_none or {}).get(ident[0])
                    if not reason:
                        raise PolicyError("completion-missing",
                                          f"effect step {ident[0]} attempt {ident[2]} has no completion evidence; pass "
                                          "completion_none={step_id: reason} (or issue a status: unknown completion) to close")
                    entry["completion"] = {"status": "none", "reason": reason}
            steps.append(entry)
        manifest["steps"] = steps
        run = {
            "dec_version": DEC_VERSION, "kind": "run",
            "subject": subject,
            "manifest": manifest,
            "head": head,
            "time_bounds": {"start": members[0]["issued_at"], "end": members[-1]["issued_at"]},
        }
        prov = self.store.provider()
        run["issuer"] = {"id": self.store.issuer_id, "key_id": prov.key_id}
        run["issued_at"] = now_iso()
        probe = copy.deepcopy(run); probe["signature"] = _PLACEHOLDER_SIG
        errs = list(_VALIDATOR.iter_errors(probe))
        if errs:
            raise PolicyError("schema", f"run schema: {best_match(errs).message[:120]}")
        sig = prov.sign(jcs({k: v for k, v in run.items() if k != "signature"}))
        run["signature"] = {"alg": "Ed25519", "value": base64.b64encode(sig).decode()}
        closure = {k: manifest[k] for k in ("outcome", "termination", "terminated_at") if k in manifest}
        if children:
            closure["children"] = [ch["run_id"] for ch in children]
        self.store.log("run-closed", run_id=run_id, steps=len(steps), head=head,
                       **({"flow": subject["flow"]} if "flow" in subject else {}), **closure)
        return run


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("init", "rotate", "revoke", "register-flows", "init-policy-authority", "register-approver",
                 "trust-bundle", "status"):
        s = sub.add_parser(name)
        s.add_argument("--dir", default=".dec-authority")
        if name in ("init", "init-policy-authority"):
            s.add_argument("--issuer-id", required=True)
        if name == "register-approver":
            s.add_argument("--id", required=True, help="approver id, e.g. approver:a.example")
            s.add_argument("--key-id", required=True, help="the approver's key id (never an issuing key id)")
            s.add_argument("--public-key-pem", required=True, help="PEM file: the public half of the approver's own key")
        if name == "revoke":
            s.add_argument("--key-id", required=True)
        if name == "register-flows":
            s.add_argument("--id", required=True, help="registry id, e.g. flows.operator.example")
            s.add_argument("--ref", required=True, help="repo-root-relative path or URL of the registry")
            s.add_argument("--public-key-pem", help="PEM file: the registry's countersignature key (slot only in v0.2)")
        if name == "trust-bundle":
            s.add_argument("--out")
    args = ap.parse_args(argv)
    store = AuthorityStore(args.dir)
    if args.cmd == "init":
        kid = store.init(args.issuer_id)
        print(f"initialized issuer '{args.issuer_id}' at {args.dir}; active key {kid}")
    elif args.cmd == "rotate":
        print(f"rotated; active key {store.rotate()}")
    elif args.cmd == "revoke":
        store.revoke(args.key_id)
        print(f"revoked {args.key_id}")
    elif args.cmd == "register-flows":
        pem = pathlib.Path(args.public_key_pem).read_text() if args.public_key_pem else None
        store.register_flow_registry(args.id, args.ref, pem)
        print(f"registered flow registry '{args.id}' -> {args.ref}")
    elif args.cmd == "init-policy-authority":
        kid = store.init_policy_authority(args.issuer_id)
        print(f"policy authority '{args.issuer_id}': key {kid} (published as policy_authorities[])")
    elif args.cmd == "register-approver":
        store.register_approver(args.id, args.key_id, pathlib.Path(args.public_key_pem).read_text())
        print(f"registered approver '{args.id}' key {args.key_id} (published as approvers[])")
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
        for r in s.get("flow_registries", []):
            print(f"  flow registry {r['id']} -> {r['ref']}" + (" (key present)" if r.get("public_key_pem") else ""))
        pa = s.get("policy_authority")
        if pa:
            print(f"  policy authority {pa['id']}; active {pa['active_key_id']}")
        for a in s.get("approvers", []):
            print(f"  approver {a['id']} key {a['key_id']} ({a['status']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
