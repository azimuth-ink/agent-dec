#!/usr/bin/env python3
"""DEC reference verifier (offline), spec v0.2.

Implements the verification procedure from the companion paper (§5):

  1.  Structural  — schema-validate every certificate (dec_version "0.2";
                    "0.1" accepted with a warning and verified under v0.1
                    rules); check chain arithmetic (each chain.prev == digest
                    of the canonical signed predecessor; positions
                    contiguous; run certificate's manifest digests, head and
                    run_id match the steps).
  1b. Flow binding — when subject.flow is present (spec/01 FB1-FB4):
        internal half (no registry needed):
          FB1 subject.step_id == subject.flow.step
          FB2 run_id != trace_id is the informational note `explicit-run-id`
          FB3 the run certificate's subject.flow / subject.trace_id agree with
              every step certificate; each manifest entry's flow_step mirrors
              its certificate's subject.flow.step (present iff bound)
        registry half (--flow-registry DIR, or a dec-trust/0.2 bundle's
        flow_registries[] entry with a local ref):
          FB4 flow.id@flow.version resolves and declares the step; a declared
              method.digest equals the certificate's (binding B5); the issued
              class is not more deterministic than a declared nd_class (a
              less deterministic class is the note `class-downgrade`).
        Without a registry the registry half is reported as UNCHECKED, never
        as passed. Any FB violation is the per-step verdict
        `flow-binding-mismatch` with its reason (step-id | run-binding |
        flow-not-found | method-digest | class).
  1c. Reference integrity (revision 2026-10-11; spec/01 "Claims manifest")
        — for every claim in a certificate's claims[]: ref.step_id resolves
        to a step certificate or attestation of this run (else finding
        `claim-unreferenced`); that member precedes the claiming one in chain
        order (else `claim-order`); without ref.path the claim's commitment
        equals the member's outputs.commitment, with ref.path it equals the
        disclosed field's commitment sha256(field salt ‖ JCS(field)) — the
        outputs disclosure file's optional `fields: {<pointer>: <salt>}` —
        (else `claim-commitment-mismatch`); a path-level claim whose field is
        not disclosed is UNCHECKED, never passed. The step reads digests and
        chain positions only; it never opens the claiming step's output.
  1d. Effect evidence (revision 2026-10-11; spec/01 "Verification step 1d")
        — for every effect step (declared effect: true when the flow is
        supplied, or carrying subject.idempotency_key_commitment, or named
        by evidence in the chain), reported in independent parts:
        (a) authorization: the nearest preceding kind: authorization member
            for the same key and attempt has decision allow, intended_inputs
            equal to the certificate's inputs.commitment, and a signature
            that verified against a policy_authorities[] key (B10), else
            finding `effect-without-authorization` (a deny followed by a
            certificate is this finding); decision.expiry, when present, is
            not before issued_at, else `authorization-expired`; with the
            declaration's max_decision_age_s, as_of is within that age of
            issued_at (B16), else `authorization-stale`, UNCHECKED without it.
            An allow that no step certificate follows for the same key and
            attempt (the step was cancelled, or the run closed, after its
            authorization) is the informational note
            `authorization-unconsumed` (erratum 2026-11-05); a deny followed
            by nothing is the refusal honoured and is not noted.
        (b) approval: when the decision cites a human_approval, the
            attestation is supplied (approvals/<digest hex>.json beside the
            chain, or --approvals), its digest matches approval_ref, it
            verifies against an approvers[] key whose id is not an issuing
            key id (B11), else `sod-violation`; its intended_action
            commitment equals the certificate's inputs.commitment (B15),
            else `approval-payload-mismatch`; the certificate's issued_at
            lies within its validity window, else `authorization-expired`;
            UNCHECKED without an approvals directory; the method_correctness
            inequality is UNCHECKED (no such attestations are inputs).
        (c) grants and children: every step certificate and authorization
            evidence of the run carries one task_grant_commitment (B13),
            else the verdict flow-binding-mismatch with reason `grant`; a
            parent with termination cancelled and manifest children[] —
            with --runs-dir and the declaration's cancel_propagation_s —
            has every child's run certificate (verified) with termination
            cancelled | completed and issued_at no later than the parent's
            cancellation instant (manifest terminated_at, else the run
            certificate's issued_at) plus the window, else finding
            `cancellation-not-propagated` (B14; the reading is then
            divergent); UNCHECKED without the directory or the declaration.
            Scope containment is NOT verified (the grant issuer's job).
        (d) completion and attempts: a kind: completion member follows the
            certificate with the same key and attempt, or the manifest entry
            records completion: {status: none, reason} (B10) — neither is the
            informational note `completion-missing`; attempt_id > 1 requires
            the previous attempt's completion with status failed | reconciled
            (B17), else finding `retry-without-reconciliation`.
        Findings (FINDING lines) sit beside the per-step verdicts, never in
        place of them: the verdict set is unchanged, the run report lists
        every finding, and a run with any finding is NOT CLEAN (exit 3 when
        the evidence is otherwise verified; exit 1 still means an evidence
        failure, which a finding never hides).
      Chain members are every *.dec.json in the run directory except
      run.dec.json: step certificates (no `kind`) and the evidence artifacts
      (kind: authorization, signed by a policy_authorities[] key of the
      trust bundle; kind: completion), sorted by chain.position; the chain walk crosses
      kinds and `head` is the digest of the last member of any kind;
      manifest.steps[] lists step certificates only.
  2.  Signatures  — Ed25519 against the issuer key, resolved either from a
                    single --pubkey PEM or from a --trust-bundle
                    (dec-trust/0.1 or dec-trust/0.2): (issuer.id, key_id)
                    lookup; revoked keys always fail; issued_at must fall
                    inside the key's validity window.
  3.  Disclosure  — when payload+salt files are present, recompute salted
                    commitments; mismatch names the field.
  4.  Replay      — ND0 steps with disclosed inputs and a resolvable method
                    are re-executed in the bundled mini deterministic runtime
                    (calc.v0); output must match the disclosed output payload
                    bit-for-bit AND its commitment. A step whose method.kind
                    is hosted (revision 2026-10-11) is never replayed: its
                    digest names a configuration record, validated against
                    the disclosed record when one is in the methods
                    directory; an ND1 hosted step carries evidence type
                    configuration_record (replay: none) and is
                    verified-attested.
  5.  Verdict     — per step {verified-replayed | verified-attested |
                    disclosed-mismatch | chain-broken | signature-invalid |
                    flow-binding-mismatch} (a document that fails the schema
                    is `structural-invalid`: not a certificate at all); the
                    RUN VERDICT is the weakest step verdict.

  Conformance reading (binding B6; spec/01 "Conformance reading of the
  manifest") — only when the run certificate carries subject.flow AND the
  flow resolved in a registry: the manifest's flow_step values in chain order
  are read against the declared step DAG and reported as
  convergent | divergent(...) | absent(...) (| failed-run(...) for a loop
  bound with on_exceed: fail). It is printed AFTER the evidence verdict under
  its own heading and never changes it. --require-convergent makes a
  non-convergent reading exit 2 (evidence intact; exit 1 is reserved for
  evidence failures).
  Reading extended for declared degradation (revision 2026-10-11, binding
  B9): a manifest entry with `via: on_fail` is convergent iff the declared
  flow has that degradation edge (on_fail.to, or the {to} form of
  bound.on_exceed / attempts.on_exceed) from the preceding step; a run whose
  `outcome` is the outcome a step's declared edge names is read as having
  taken that edge; re-entering the primary path after a `latch: true` edge
  is divergent; an `outcome` outside the declared (or default) outcomes is
  divergent; `block` reached by an edge from a step not declared ND0/ND1 is
  divergent (gate authority, B12); `termination: cancelled | expired`, when
  recorded, leaves the unrun steps not absent. Without a manifest the latch
  and outcome rules have nothing to read and are not reported as passed.

Canonicalization is RFC 8785 via the `rfc8785` library (as of 0.2.0; the
v0.1 tooling's JCS-compatible subset is retired, see CHANGELOG).

Exit 0 only if every evidence check passes with no finding (3 = evidence
verified but findings from steps 1c/1d; and, with --require-convergent, 2
when the reading is not convergent).

Usage:
  verify_dec.py                                   # examples/ (cargo-load-margin run)
  verify_dec.py --dir examples/flow-bound          # registry half of 1b unchecked
  verify_dec.py --dir examples/flow-bound --flow-registry examples/flow-bound/flows
  verify_dec.py --dir RUN --trust-bundle trust-bundle.json
"""
import argparse
import base64
import hashlib
import json
import pathlib
import sys
from datetime import datetime, timedelta

import rfc8785
from jsonschema import Draft202012Validator
from jsonschema.exceptions import best_match
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.exceptions import InvalidSignature

try:
    import yaml
except ImportError:  # pragma: no cover - only needed for --flow-registry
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
CURRENT_DEC_VERSION = "0.2"
TRUST_FORMATS = ("dec-trust/0.1", "dec-trust/0.2")
ND_ORDER = {"ND0": 0, "ND1": 1, "ND2": 2, "ND3": 3}   # lower = more deterministic
REPLAYABLE = ("ND0", "ND1")
# Weakest first: the run verdict is the weakest step verdict (paper §5 step 5).
VERDICT_ORDER = ["structural-invalid", "signature-invalid", "chain-broken", "disclosed-mismatch",
                 "flow-binding-mismatch", "verified-attested", "verified-replayed"]
# Chain members by `kind` (absent = step certificate) and the trust-bundle class that verifies each.
CHAIN_KINDS = ("step", "authorization", "completion")
ISSUER_CLASS = {"step": "keys", "completion": "keys", "authorization": "policy_authorities", "run": "keys"}
COMPLETION_OK_FOR_RETRY = ("failed", "reconciled")                  # binding B17
EXIT_FINDINGS = 3                                                   # evidence verified, but steps 1c/1d found something


def parse_ts(ts: str) -> datetime:
    """RFC 3339 -> aware datetime (Python 3.10-safe: Z and >6 fractional digits)."""
    t = ts.strip()
    if t.endswith("Z") or t.endswith("z"):
        t = t[:-1] + "+00:00"
    if "." in t:
        head, rest = t.split(".", 1)
        n = 0
        while n < len(rest) and rest[n].isdigit():
            n += 1
        frac, tz = rest[:n], rest[n:]
        t = f"{head}.{frac[:6].ljust(6, '0')}{tz}"
    return datetime.fromisoformat(t)


def load_runs_dir(directory) -> dict:
    """{run_id: (path, run certificate)} for every run.dec.json under
    `directory` (one subdirectory per run_id, or any layout)."""
    root = pathlib.Path(directory)
    if not root.is_dir():
        raise SystemExit(f"--runs-dir is not a directory: {root}")
    index = {}
    for fp in sorted(root.rglob("run.dec.json")):
        try:
            doc = json.loads(fp.read_text())
        except (ValueError, UnicodeDecodeError):
            continue
        if isinstance(doc, dict) and doc.get("kind") == "run" and isinstance(doc.get("subject"), dict):
            index.setdefault(doc["subject"].get("run_id"), (fp, doc))
    return index


def member_kind(doc) -> str | None:
    """'step' for a step certificate (no `kind`), 'authorization' /
    'completion' for the evidence artifacts, else None (not a chain member)."""
    if not isinstance(doc, dict):
        return None
    if "kind" not in doc:
        return "step"
    return doc["kind"] if doc["kind"] in CHAIN_KINDS else None


def effect_ident(doc: dict) -> tuple:
    """(step_id, idempotency_key_commitment|None, attempt_id|None): what an
    effect step's certificate and its evidence are matched on (binding B10)."""
    s = doc["subject"]
    return s["step_id"], s.get("idempotency_key_commitment"), s.get("attempt_id")


def jcs(obj) -> bytes:
    """RFC 8785 (JSON Canonicalization Scheme) bytes, via the rfc8785 library."""
    return rfc8785.dumps(obj)


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def cert_digest(signed_cert: dict) -> str:
    return sha(jcs(signed_cert))


# ---- bundled mini deterministic runtime (det-runtime-profile-1 subset) ----
# Only reviewed procedure shapes are supported — no eval, no ambient state.
# Each entry is keyed by the exact `procedure` string of a calc.v0 artifact.
CALC_V0_PROCEDURES = {
    "margin = payload_limit - current_load":
        lambda i: {"margin": i["payload_limit"] - i["current_load"]},
    "pounds = round(kilograms * 2.20462, 1)":
        lambda i: {"pounds": round(i["kilograms"] * 2.20462, 1)},
    "decision = 'approve' if exposure <= limit else 'refer'":
        lambda i: {"decision": "approve" if i["exposure"] <= i["limit"] else "refer"},
    "request = {'sku': sku.strip().upper(), 'quantity': int(quantity)}":
        lambda i: {"request": {"sku": i["sku"].strip().upper(), "quantity": int(i["quantity"])}},
    "authorized = session_valid and role in ('customer', 'agent')":
        lambda i: {"authorized": bool(i["session_valid"]) and i["role"] in ("customer", "agent")},
    "price = round(quantity * unit_price, 2)":
        lambda i: {"price": round(i["quantity"] * i["unit_price"], 2)},
    "envelope = {'to': customer_ref, 'document_id': document_id, 'channel': 'email'}":
        lambda i: {"envelope": {"to": i["customer_ref"], "document_id": i["document_id"], "channel": "email"}},
}


def execute_method(method_doc: dict, inputs: dict):
    kind = method_doc.get("method_kind")
    if kind == "calc.v0":
        fn = CALC_V0_PROCEDURES.get(method_doc.get("procedure"))
        if fn is None:
            raise ValueError("unknown calc.v0 procedure")
        return fn(inputs)
    raise ValueError(f"unsupported method_kind: {kind}")


def verify_signature(cert: dict, pubkey) -> bool:
    unsigned = {k: v for k, v in cert.items() if k != "signature"}
    try:
        sig = base64.b64decode(cert["signature"]["value"], validate=True)
        pubkey.verify(sig, jcs(unsigned))
        return True
    except (InvalidSignature, ValueError, rfc8785.CanonicalizationError):
        return False


def disclosure_stem(path: pathlib.Path, cert: dict, disclose: pathlib.Path) -> str:
    """The stem of a step certificate's disclosure files: `<sid>` for
    `step-<sid>.dec.json`; for any other file name (a repeated step written as
    `step-<sid>.<n>.dec.json`, a re-signed negative), the file stem after
    `step-` when such disclosure files exist, else `<sid>`."""
    sid = cert["subject"]["step_id"]
    name = path.name
    if name.startswith("step-") and name.endswith(".dec.json"):
        stem = name[len("step-"):-len(".dec.json")]
        if stem != sid and (disclose / f"{stem}-inputs.json").exists():
            return stem
    return sid


def resolve_pointer(doc, path: str):
    """RFC 6901 JSON Pointer resolution; raises KeyError when the path does
    not resolve."""
    cur = doc
    for raw in path.split("/")[1:]:
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, list):
            cur = cur[int(token)]
        elif isinstance(cur, dict) and token in cur:
            cur = cur[token]
        else:
            raise KeyError(path)
    return cur


def field_commitment(payload, path: str, salt: str) -> str:
    """Per-field commitment under salted-jcs-sha256: sha256(salt ‖ JCS(field))
    — the commitment a path-level claim carries (spec/01 "Claims manifest")."""
    return sha(salt.encode() + jcs(resolve_pointer(payload, path)))


def disclosed_field(disclosure_path: pathlib.Path, path: str):
    """-> (payload, salt) for a field disclosed in a step's outputs file, where
    the file's optional `fields` maps a JSON Pointer to that field's salt;
    (None, None) when the file or the field's salt is absent."""
    if not disclosure_path.exists():
        return None, None
    d = json.loads(disclosure_path.read_text())
    salt = (d.get("fields") or {}).get(path)
    if salt is None:
        return None, None
    return d["payload"], salt


def check_commitment(commit_obj: dict, disclosure_path: pathlib.Path):
    if not disclosure_path.exists():
        return None, None  # nothing disclosed; commitment stands unopened
    d = json.loads(disclosure_path.read_text())
    recomputed = sha(d["salt"].encode() + jcs(d["payload"]))
    return recomputed == commit_obj["commitment"], d["payload"]


# ---- trust bundle & key resolution ----
def load_trust_bundle(path: pathlib.Path) -> dict:
    bundle = json.loads(path.read_text())
    fmt = bundle.get("format")
    if fmt not in TRUST_FORMATS:
        raise SystemExit(f"{path}: unsupported trust bundle format {fmt!r} (expected one of {TRUST_FORMATS})")
    return bundle


def bundle_class(bundle: dict, klass: str) -> dict:
    """{(issuer id, key_id): entry} for one trust-bundle class: `keys[]`
    (issuer id = the bundle's issuer), or `policy_authorities[]` /
    `approvers[]` (revision 2026-10-11; each entry carries its own `id`)."""
    out = {}
    for k in bundle.get(klass, []) or []:
        iid = bundle["issuer"]["id"] if klass == "keys" else k.get("id")
        out[(iid, k["key_id"])] = {
            "pub": load_pem_public_key(k["public_key_pem"].encode()),
            "status": k.get("status", "active"),
            "not_before": k.get("not_before", ""),
            "not_after": k.get("not_after"),
        }
    return out


def build_resolver(pubkey_path, bundle: dict | None):
    """Return resolve(cert, klass='keys') -> (pubkey|None, reason|None). `klass`
    is the trust-bundle class the artifact's issuer must resolve in: `keys`
    for step certificates, completion evidence and run certificates;
    `policy_authorities` for authorization evidence; `approvers` for
    human_approval attestations. With a single --pubkey only `keys` can be
    resolved; the other classes are unverifiable, never verified."""
    if bundle is not None:
        classes = {k: bundle_class(bundle, k) for k in ("keys", "policy_authorities", "approvers")}

        def resolve(cert, klass="keys"):
            ident = (cert["issuer"]["id"], cert["issuer"]["key_id"])
            e = classes[klass].get(ident)
            if e is None:
                return None, f"issuer key {ident[0]}/{ident[1]} not in trust bundle class {klass}[]"
            if e["status"] == "revoked":
                return None, f"key {ident[1]} is revoked"
            ts = cert["issued_at"]  # fixed-format zulu timestamps: string compare is order-correct
            if ts < e["not_before"] or (e["not_after"] and ts > e["not_after"]):
                return None, f"issued_at outside key {ident[1]} validity window"
            return e["pub"], None
        return resolve

    pub = load_pem_public_key(pathlib.Path(pubkey_path).read_bytes())

    def resolve(cert, klass="keys"):
        if klass != "keys":
            return None, f"no {klass}[] key material (a single --pubkey resolves keys[] only; pass --trust-bundle)"
        return pub, None
    return resolve


# ---- flow registry (read-only input to step 1b and the conformance reading) ----
def load_flow_registry(directory, index: dict | None = None) -> dict:
    """Index every *.flow.yaml under `directory` by (metadata.id,
    metadata.version) -> [(path, doc)]. Documents are assumed to have passed
    the companion validator (flow.spec/v0.2, R1-R11); not re-validated here."""
    if yaml is None:
        raise SystemExit("pyyaml is required for --flow-registry (pip install pyyaml)")
    root = pathlib.Path(directory)
    if not root.is_dir():
        raise SystemExit(f"flow registry is not a directory: {root}")
    index = {} if index is None else index
    for fp in sorted(root.rglob("*.flow.yaml")):
        doc = yaml.safe_load(fp.read_text())
        if not isinstance(doc, dict):
            continue
        meta = doc.get("metadata") or {}
        index.setdefault((meta.get("id"), str(meta.get("version"))), []).append((fp, doc))
    return index


def resolve_flow(index: dict, flow_id: str, version: str):
    """-> ((path, doc), None) or (None, reason)."""
    matches = index.get((flow_id, str(version)), [])
    if not matches:
        return None, f"flow {flow_id}@{version} not found in the flow registry"
    if len(matches) > 1:
        return None, f"flow {flow_id}@{version} is declared in {len(matches)} registry files (ambiguous)"
    return matches[0], None


def flow_steps(doc: dict) -> list:
    return [s for s in ((doc.get("spec") or {}).get("steps") or []) if isinstance(s, dict)]


def declared_step(doc: dict, step_id: str):
    for s in flow_steps(doc):
        if s.get("id") == step_id:
            return s
    return None


# ---- conformance reading (spec/01 "Conformance reading of the manifest") ----
DEFAULT_OUTCOMES = ("allow", "block", "clarify", "review", "error")   # flow.spec default when spec.outcomes is absent


def declared_outcomes(doc: dict) -> list:
    """The flow's declared outcomes, or the companion validator's default set
    when `spec.outcomes` is absent (never materialized into the document)."""
    outcomes = (doc.get("spec") or {}).get("outcomes")
    return list(outcomes) if isinstance(outcomes, list) and outcomes else list(DEFAULT_OUTCOMES)


def _target(obj):
    """{to: step} | {outcome: name} | 'fail' | 'flag' | None -> (kind, value)."""
    if isinstance(obj, dict):
        if obj.get("to"):
            return "to", obj["to"]
        if obj.get("outcome"):
            return "outcome", obj["outcome"]
    elif obj == "fail":
        return "outcome", "error"
    return None, None


def degradation_edges(step: dict) -> list:
    """The declared degradation edges leaving a step, as (field, kind, value,
    latch): on_fail {to|outcome, latch?}, bound.on_exceed and
    attempts.on_exceed in their {to|outcome} forms (`fail` reads as
    {outcome: error}; `flag` declares no edge)."""
    edges = []
    for field, obj in (("on_fail", step.get("on_fail")),
                       ("bound.on_exceed", (step.get("bound") or {}).get("on_exceed") if isinstance(step.get("bound"), dict) else None),
                       ("attempts.on_exceed", (step.get("attempts") or {}).get("on_exceed") if isinstance(step.get("attempts"), dict) else None)):
        kind, value = _target(obj)
        if kind:
            edges.append((field, kind, value, bool(isinstance(obj, dict) and obj.get("latch"))))
    return edges


def gate_authority_reason(step: dict, outcome: str):
    """Gate authority (D14; paper §6.4, binding B12): the rule itself is the
    companion validator's R14 on declarations, not a verifier rule. The
    conformance reading only notes, as a divergence reason, that a `block`
    outcome was reached by an edge from a step whose declared class is
    ND2/ND3 or undeclared. Returns the reason, or None."""
    if outcome != "block":
        return None
    dclass = step.get("nd_class")
    if dclass in REPLAYABLE:
        return None
    return (f"gate-authority: block reached from {step.get('id')}, whose declared class is "
            f"{dclass or 'undeclared'} (binding B12: only an ND0/ND1 step may be the source of an edge "
            f"whose target is block)")


def _dag(doc: dict):
    """Declared step graph: ids in document order, adjacency with the linear
    default (as in the companion validator's R6) plus resolvable `on_fail.to`
    edges (the companion validator reads them as step-graph edges too), the
    forward DAG and the back-edges (DFS classification from the first step:
    an edge into a step still on the DFS stack is a back-edge — a loop step's
    return to itself or to an ancestor, or a loop body's return to the loop
    step that heads it). `primary` holds the `next` edges alone: the path a
    run takes when nothing degrades."""
    steps = flow_steps(doc)
    ids = [s.get("id") for s in steps]
    kinds = {s.get("id"): s.get("kind", "sync") for s in steps}
    adj, primary = {}, {}
    for i, s in enumerate(steps):
        nxt = [n for n in (s.get("next") or ([ids[i + 1]] if i + 1 < len(ids) else [])) if n in kinds]
        primary[s.get("id")] = list(nxt)
        on_fail = s.get("on_fail") if isinstance(s.get("on_fail"), dict) else {}
        to = on_fail.get("to")
        if to in kinds and to != s.get("id") and to not in nxt:
            nxt = nxt + [to]
        adj[s.get("id")] = nxt
    forward = {u: [] for u in ids}
    back = set()
    color = {}
    if ids:
        root = ids[0]
        color[root] = 1
        stack = [(root, iter(adj[root]))]
        while stack:
            u, it = stack[-1]
            for v in it:
                if color.get(v) == 1:
                    back.add((u, v))
                    continue
                forward[u].append(v)
                if color.get(v) is None:
                    color[v] = 1
                    stack.append((v, iter(adj[v])))
                    break
            else:
                color[u] = 2
                stack.pop()
    # transitive reachability over the full graph (small graphs: brute force)
    reach = {u: set() for u in ids}
    for u in ids:
        seen, todo = set(), list(adj[u])
        while todo:
            v = todo.pop()
            if v in seen:
                continue
            seen.add(v)
            todo.extend(adj[v])
        reach[u] = seen
    return ids, kinds, adj, forward, back, reach, {s.get("id"): s for s in steps}


def _entries(realized: list) -> list:
    """Normalize the manifest input: each entry is (step_id, flow_step|None)
    or {step_id, flow_step?, via?, key?, attempt?}; returns dicts with
    `via` defaulting to primary (spec/01: absent means primary)."""
    out = []
    for e in realized:
        if isinstance(e, dict):
            d = {"step_id": e.get("step_id"), "flow_step": e.get("flow_step"),
                 "via": e.get("via") or "primary", "key": e.get("key"), "attempt": e.get("attempt")}
        else:
            sid, fs = e
            d = {"step_id": sid, "flow_step": fs, "via": "primary", "key": None, "attempt": None}
        out.append(d)
    return out


def _collapse_attempts(entries: list) -> list:
    """Attempts collapse (spec/01 "Reading extended", revision 2026-10-11):
    consecutive entries with the same flow_step whose certificates share an
    idempotency key commitment and carry increasing attempt_id are one
    declared step for the reading; `attempts` counts them."""
    out = []
    for e in entries:
        last = out[-1] if out else None
        if (last is not None and e["flow_step"] is not None and e["flow_step"] == last["flow_step"]
                and e["key"] and e["key"] == last["key"] and e["attempt"] and last["last_attempt"]
                and e["attempt"] > last["last_attempt"]):
            last["attempts"] += 1
            last["last_attempt"] = e["attempt"]
            continue
        d = dict(e)
        d["attempts"], d["last_attempt"] = 1, e["attempt"]
        out.append(d)
    return out


def conformance_reading(flow_doc: dict, realized: list, *, outcome=None, termination=None,
                        children_ok=None) -> dict:
    """`realized`: the manifest in chain order as [(step_id, flow_step|None)]
    or as dicts {step_id, flow_step, via, key, attempt} (see _entries).
    `outcome` / `termination`: the manifest's fields when recorded.
    `children_ok`: the result of the cancellation-propagation check (step
    1d(c)): True, False (finding cancellation-not-propagated) or None
    (unchecked). Returns {reading, realized, manifest, divergent[], absent[],
    failed[], degraded[], notes[]} where reading is convergent | divergent |
    absent | failed-run.

    Rules (spec/01): divergent if any entry is unbound or names an undeclared
    step, if a step repeats without a declared `kind: loop` step on its
    cycle, or if the order is not a topological order of the declared DAG
    restricted to the steps that ran (checked on the first and last
    occurrence of each step; a loop back-edge may precede an ancestor);
    absent if a declared step has no entry, except steps reachable only
    through a branch not taken at a declared `choice`; a loop step whose
    repeat count exceeds bound.max is divergent (on_exceed: flag) or a failed
    run (on_exceed: fail); convergent otherwise.

    Reading extended for declared degradation (revision 2026-10-11, binding
    B9): an entry with `via: on_fail` is convergent iff the preceding
    entry's declared step has a degradation edge to it (on_fail.to, or the
    {to} form of bound.on_exceed / attempts.on_exceed); a run that ends in
    the outcome a step's declared edge names is read as having taken that
    edge (the step's primary successors are not absent); a step that ran
    after a `latch: true` edge was taken, off the primary path from the
    edge's target, is a latched re-entry (divergent); `outcome` not among
    the declared outcomes (or the default five) is divergent; `block`
    reached by an edge from a step whose declared class is not ND0/ND1 is
    divergent (gate authority, binding B12); `termination` cancelled or
    expired, when recorded, leaves the unrun steps not absent; a
    cancellation-propagation finding on the parent makes it divergent. These
    rules read the manifest; without one they have nothing to read and are
    not reported as passed.

    Erratum 2026-11-05 (the exits a bound provides are taken in place of
    the execution they forbid): a loop step that is the run's last entry
    with count == bound.max, the run ending in its on_exceed outcome
    (`fail` reads as {outcome: error}), has taken that exit — convergent by
    declaration, its primary successors not absent; a count above bound.max
    keeps the readings above. Likewise an effect step whose collapsed count
    reaches attempts.max and whose run then ends in its on_exceed outcome
    (or continues at its on_exceed step via on_fail) has taken that exit;
    the authority refuses attempt max + 1 (gate 2i), so a count above the
    bound occurs only in an ungated chain and is read as before."""
    ids, kinds, adj, forward, back, reach, by_id = _dag(flow_doc)
    primary = {}
    for i, s in enumerate(flow_steps(flow_doc)):
        primary[s.get("id")] = [n for n in (s.get("next") or ([ids[i + 1]] if i + 1 < len(ids) else [])) if n in kinds]
    entries = _collapse_attempts(_entries(realized))
    divergent, absent, failed, degraded, notes = [], [], [], [], []
    seq = []
    for pos, e in enumerate(entries, 1):
        sid, fs = e["step_id"], e["flow_step"]
        if fs is None:
            divergent.append(f"off-plan: [{sid}] at position {pos} is unbound (no subject.flow)")
        elif fs not in kinds:
            divergent.append(f"off-plan: {fs} at position {pos} is not a step of the declared flow")
        seq.append(fs if fs in kinds else None)
    ran = [s for s in seq if s is not None]
    first, last, count = {}, {}, {}
    for i, s in enumerate(ran):
        first.setdefault(s, i)
        last[s] = i
        count[s] = count.get(s, 0) + 1
    loop_steps = [s for s in ids if kinds[s] == "loop" and s in reach[s]]

    def may_repeat(s):
        return any(s == L or (L in reach[s] and s in reach[L]) for L in loop_steps)

    for s in ids:
        if count.get(s, 0) > 1 and not may_repeat(s):
            divergent.append(f"repeat: {s} ran {count[s]} times without a declared loop step on its cycle")
    exits = []          # (step, edge field) for declared edges to an outcome the run ended in
    for L in loop_steps:
        bound = by_id[L].get("bound") or {}
        mx, on_exceed = bound.get("max"), bound.get("on_exceed", "flag")
        n = count.get(L, 0)
        kind, value = _target(on_exceed)
        if isinstance(mx, int) and n == mx and ran and ran[-1] == L and kind == "outcome" and outcome == value:
            # the cap taken in place of iteration max + 1 (erratum 2026-11-05): the loop step is the run's
            # last entry and the run ended in the declared on_exceed outcome (`fail` reads as {outcome: error})
            degraded.append(f"{L} -> outcome {value} (bound.on_exceed{': fail' if on_exceed == 'fail' else ''} "
                            f"at bound.max {mx})")
            exits.append((L, "bound.on_exceed"))
        elif isinstance(mx, int) and n > mx:
            if on_exceed == "fail":
                failed.append(f"loop-exceeded: {L} ran {n} times > bound.max {mx} (on_exceed: fail)")
            elif kind == "outcome":
                if outcome == value:
                    degraded.append(f"{L} -> outcome {value} (bound.on_exceed after {n} iterations)")
                    exits.append((L, "bound.on_exceed"))
                else:
                    divergent.append(f"loop-exceeded: {L} ran {n} times > bound.max {mx} and the run did not end in "
                                     f"the declared on_exceed outcome {value} (outcome: {outcome})")
            elif kind == "to":
                divergent.append(f"loop-exceeded: {L} ran {n} times > bound.max {mx} (on_exceed: to {value})")
            else:
                divergent.append(f"loop-exceeded: {L} ran {n} times > bound.max {mx} (on_exceed: flag)")
    for u in ids:
        for v in forward[u]:
            if u in first and v in first and (first[u] > first[v] or last[u] > last[v]):
                divergent.append(f"order: {v} precedes {u}, but the declared flow has {u} -> {v}")

    # --- declared degradation (B9): via: on_fail entries, latches, outcome, gate authority ---
    taken = {}          # step -> target it degraded to by a taken `to` edge
    latched = []        # (index of the on_fail entry, source step, target step)
    for i, e in enumerate(entries):
        if e["via"] != "on_fail":
            continue
        fs = e["flow_step"]
        if fs not in kinds:
            continue                                   # already divergent (off-plan)
        prev_entries = [p for p in entries[:i] if p["flow_step"] in kinds]
        if not prev_entries:
            divergent.append(f"degradation: {fs} at position {i + 1} is reached via on_fail with no preceding step")
            continue
        src = prev_entries[-1]["flow_step"]
        edges = [(f, k, v, l) for f, k, v, l in degradation_edges(by_id[src]) if k == "to" and v == fs]
        if not edges:
            divergent.append(f"degradation: {fs} at position {i + 1} is reached via on_fail, but the declared flow has no "
                             f"on_fail or on_exceed edge {src} -> {fs}")
            continue
        field, _, _, latch = edges[0]
        taken[src] = fs
        degraded.append(f"{src} -> {fs} ({field}{', latched' if latch else ''})")
        if latch:
            latched.append((i, src, fs))
    for i, src, tgt in latched:
        for j, e in enumerate(entries[i + 1:], i + 1):
            fs = e["flow_step"]
            if fs in kinds and fs not in reach.get(tgt, set()):     # off every declared path from the target
                divergent.append(f"latched re-entry: {fs} ran at position {j + 1} after the latched on_fail edge "
                                 f"{src} -> {tgt} was taken")
    if outcome is not None:
        allowed = declared_outcomes(flow_doc)
        if outcome not in allowed:
            divergent.append(f"outcome: {outcome} is not among the declared outcomes ({', '.join(allowed)})")
        elif ran:
            L = ran[-1]
            for field, kind, value, _ in degradation_edges(by_id[L]):
                if field == "on_fail" and kind == "outcome" and value == outcome and (L, field) not in exits:
                    exits.append((L, field))
                    degraded.append(f"{L} -> outcome {value} ({field})")
                    reason = gate_authority_reason(by_id[L], value)
                    if reason:
                        divergent.append(reason)
                    break
    # --- attempts of an effect step (binding B10/B17 are the verifier's step 1d; here only the count) ---
    for i, e in enumerate(entries):
        fs = e["flow_step"]
        if fs not in kinds or e["attempts"] < 1:
            continue
        attempts = by_id[fs].get("attempts") if isinstance(by_id[fs].get("attempts"), dict) else None
        mx = attempts.get("max") if attempts else None
        if isinstance(mx, int) and e["attempts"] >= mx:
            kind, value = _target(attempts.get("on_exceed"))
            over = e["attempts"] > mx                       # beyond the bound: only an ungated chain gets here (gate 2i)
            last_in_flow = i == len(entries) - 1 or all(x["flow_step"] not in kinds for x in entries[i + 1:])
            if kind == "outcome":
                if outcome == value and last_in_flow:        # the exit taken, at the bound (erratum 2026-11-05) or beyond it
                    degraded.append(f"{fs} -> outcome {value} (attempts.on_exceed after {e['attempts']} attempts)")
                    exits.append((fs, "attempts.on_exceed"))
                elif over:
                    divergent.append(f"attempts-exceeded: {fs} ran {e['attempts']} attempts > attempts.max {mx} and the run "
                                     f"did not end in the declared on_exceed outcome {value} (outcome: {outcome})")
            elif kind == "to":                               # at the bound, a taken {to} edge is the via: on_fail entry read above
                nxt = entries[i + 1] if i + 1 < len(entries) else None
                if over and not (nxt and nxt["flow_step"] == value and nxt["via"] == "on_fail"):
                    divergent.append(f"attempts-exceeded: {fs} ran {e['attempts']} attempts > attempts.max {mx} and the run "
                                     f"did not continue at the declared on_exceed step {value} via on_fail")
            elif over:
                divergent.append(f"attempts-exceeded: {fs} ran {e['attempts']} attempts > attempts.max {mx} (no on_exceed declared)")
    if children_ok is False:
        divergent.append("cancellation-not-propagated: a child run of this cancelled parent was not cancelled or "
                         "completed within cancel_propagation_s (step 1d(c))")

    # --- absent: the primary path, re-routed by the degradation edges the run took ---
    expected, todo = set(), ([ids[0]] if ids else [])
    exited = {s for s, _ in exits}
    while todo:
        u = todo.pop()
        if u in expected:
            continue
        expected.add(u)
        if u in taken:
            succ = [taken[u]]
        elif u in exited and u == (ran[-1] if ran else None):
            succ = []
        else:
            succ = [v for v in forward[u] if v in primary.get(u, [])]
            if kinds[u] == "choice":
                picked = [v for v in succ if v in first]
                succ = picked or succ
        todo.extend(succ)
    if termination in ("cancelled", "expired"):
        absent = []
        notes.append(f"termination {termination} recorded: steps not run are not absent")
    else:
        absent = [s for s in ids if s in expected and s not in first]
    reading = "failed-run" if failed else "divergent" if divergent else "absent" if absent else "convergent"
    return {"reading": reading, "realized": seq, "manifest": realized, "entries": entries,
            "divergent": divergent, "absent": absent, "failed": failed, "degraded": degraded,
            "notes": notes, "outcome": outcome, "termination": termination}


def format_reading(result: dict) -> str:
    r = result["reading"]
    if r == "convergent":
        return "convergent"
    if r == "failed-run":
        return "failed-run(" + "; ".join(result["failed"] + result["divergent"]) + ")"
    if r == "divergent":
        return "divergent(" + "; ".join(result["divergent"]) + ")"
    return "absent(declared-not-run: " + " ".join(result["absent"]) + ")"


def realized_text(result: dict) -> str:
    """The manifest in the paper's notation: `[sid]` for an unbound entry,
    `->sid` for an entry reached via a declared on_fail edge."""
    parts = []
    for e in result.get("entries") or _collapse_attempts(_entries(result["manifest"])):
        txt = e["flow_step"] if e["flow_step"] is not None else f"[{e['step_id']}]"
        if e["via"] == "on_fail":
            txt = "->" + txt
        if e.get("attempts", 1) > 1:
            txt += f"×{e['attempts']}"
        parts.append(txt)
    return " ".join(parts) or "(empty)"


# ---- main procedure ----
def main(argv=None):
    ap = argparse.ArgumentParser(description="DEC reference verifier (offline)")
    ap.add_argument("--dir", default=str(ROOT / "examples"),
                    help="run directory: *.dec.json chain members (step certificates and evidence artifacts) + run.dec.json (default: examples/)")
    ap.add_argument("--pubkey", help="issuer public key PEM (default: trust-bundle.json, else issuer-pubkey.pem, found in --dir, its ancestors, or examples/)")
    ap.add_argument("--trust-bundle", help="dec-trust/0.1 or dec-trust/0.2 bundle; overrides --pubkey (needed to resolve policy_authorities[] and approvers[])")
    ap.add_argument("--flow-registry", action="append", default=[], metavar="DIR",
                    help="directory of *.flow.yaml (repeatable); enables the registry half of step 1b and the conformance reading")
    ap.add_argument("--disclosure", help="directory of <step>-inputs.json / <step>-outputs.json (attempt n > 1: <step>.attempt-<n>-…); an outputs file's optional fields {<pointer>: <salt>} lets path-level claims be checked (default: <dir>/disclosure)")
    ap.add_argument("--methods", help="directory of method artifacts for ND0 replay (default: <dir>/methods, else examples/methods)")
    ap.add_argument("--approvals", help="directory of human_approval attestations named <sha256 hex>.json, as decision.approval_ref names them (default: <dir>/approvals); absent: approval checks UNCHECKED")
    ap.add_argument("--runs-dir", metavar="DIR",
                    help="directory holding child runs for the cancellation-propagation check (B14): <DIR>/<run_id>/run.dec.json, or any run.dec.json below it indexed by subject.run_id; absent: UNCHECKED")
    ap.add_argument("--require-convergent", action="store_true",
                    help="exit 2 when the conformance reading is not convergent (evidence verdict unchanged)")
    args = ap.parse_args(argv)
    ex = pathlib.Path(args.dir)
    disclose = pathlib.Path(args.disclosure) if args.disclosure else ex / "disclosure"
    approvals_dir = pathlib.Path(args.approvals) if args.approvals else ex / "approvals"
    runs = load_runs_dir(args.runs_dir) if args.runs_dir else None
    if args.methods:
        methods_dir = pathlib.Path(args.methods)
    else:
        methods_dir = ex / "methods" if (ex / "methods").is_dir() else ROOT / "examples" / "methods"

    Draft202012Validator.check_schema(SCHEMA)
    validator = Draft202012Validator(SCHEMA)

    bundle = load_trust_bundle(pathlib.Path(args.trust_bundle)) if args.trust_bundle else None
    key_source = args.trust_bundle
    if bundle is None and args.pubkey is None:
        # default key material: trust-bundle.json, else issuer-pubkey.pem, in --dir and its ancestors (a
        # variant or negative run directory sits two or three levels below the examples root), then examples/
        places = [ex, *list(ex.resolve().parents)[:4], ROOT / "examples"]
        hit = next((d / name for d in places for name in ("trust-bundle.json", "issuer-pubkey.pem") if (d / name).exists()), None)
        if hit is not None:
            if hit.name == "trust-bundle.json":
                bundle, key_source = load_trust_bundle(hit), str(hit)
            else:
                args.pubkey = str(hit)
    if bundle is None:
        if args.pubkey is None:
            print("no issuer public key: pass --pubkey or --trust-bundle")
            return 1
        key_source = args.pubkey
    resolve = build_resolver(None if bundle is not None else key_source, bundle)

    # flow registries: explicit --flow-registry, then bundle flow_registries[] with local refs
    registry: dict | None = None
    registry_sources = []
    registry_notes = []
    for d in args.flow_registry:
        registry = load_flow_registry(d, registry)
        registry_sources.append(str(d))
    if bundle is not None:
        for entry in bundle.get("flow_registries", []) or []:
            ref = entry.get("ref", "")
            if "://" in ref:
                registry_notes.append(f"bundle registry {entry.get('id')}: ref {ref} is a URL; not resolved offline")
                continue
            cand = (pathlib.Path(key_source).resolve().parent / ref)
            if not cand.is_dir():
                cand = pathlib.Path(ref)
            if not cand.is_dir():
                registry_notes.append(f"bundle registry {entry.get('id')}: ref {ref} does not resolve to a directory")
                continue
            registry = load_flow_registry(cand, registry)
            registry_sources.append(f"{cand} (bundle {entry.get('id')})")
            if entry.get("public_key_pem"):
                registry_notes.append(f"bundle registry {entry.get('id')}: public_key_pem present but no signed registry "
                                      "material — registry content unauthenticated (countersignature format unspecified in v0.2)")

    # ---- load ----
    failures = []           # printed FAILED lines (evidence failures: they set per-step verdicts)
    verdicts = {}           # file name -> weakest verdict so far
    notes = []
    findings = []           # printed FINDING lines (steps 1c/1d: reported beside the verdicts, never in place of them)

    def fail(name, verdict, msg):
        failures.append(f"{name}: {verdict}: {msg}")
        cur = verdicts.get(name)
        if cur is None or VERDICT_ORDER.index(verdict) < VERDICT_ORDER.index(cur):
            verdicts[name] = verdict
        print(f"  FAILED    {verdict:<22} {name}: {msg}")

    def note(kind, name, msg):
        notes.append((kind, name, msg))
        print(f"  NOTE      {kind:<22} {name}: {msg}")

    def finding(kind, name, msg):
        findings.append((kind, name, msg))
        print(f"  FINDING   {kind:<22} {name}: {msg}")

    def load(p):
        try:
            return json.loads(p.read_text())
        except (ValueError, UnicodeDecodeError) as e:
            fail(p.name, "structural-invalid", f"not valid JSON ({str(e)[:60]})")
            return None

    members = []            # every chain member: (path, doc, kind) with kind in CHAIN_KINDS, in chain order
    for p in sorted(ex.glob("*.dec.json")):
        if p.name == "run.dec.json":
            continue
        c = load(p)
        if c is None:
            continue
        kind = member_kind(c)
        errs = list(validator.iter_errors(c)) if isinstance(c, dict) else []
        if errs or kind is None:
            e = best_match(errs) if errs else None
            fail(p.name, "structural-invalid",
                 f"schema: {e.json_path}: {e.message[:100]}" if e else
                 f"not a chain member (kind {c.get('kind')!r} is not a step certificate, authorization or completion evidence)")
            continue
        members.append((p, c, kind))
    run_path = ex / "run.dec.json"
    if not run_path.exists():
        print(f"  FAILED    structural-invalid     run.dec.json: not found in {ex}")
        print(f"\nRUN VERDICT: FAILED (no run certificate in {ex})")
        return 1
    run = load(run_path)
    if run is not None and (list(validator.iter_errors(run)) or run.get("kind") != "run"):
        errs = list(validator.iter_errors(run))
        e = best_match(errs) if errs else None
        fail("run.dec.json", "structural-invalid",
             f"schema: {e.json_path}: {e.message[:100]}" if e else "not a run certificate")
        run = None
    members.sort(key=lambda t: t[1]["chain"]["position"])
    steps = [(p, c) for p, c, k in members if k == "step"]
    evidence = [(p, c, k) for p, c, k in members if k != "step"]
    print(f"verifying {ex} ({len(steps)} step certificate(s)"
          + (f" + {len(evidence)} evidence artifact(s)" if evidence else "") + f" + run certificate); keys: {key_source}")

    # ---- 1. structural + 2. signatures + chain (every member, whatever its kind) ----
    for p, c, k in members:
        if c["dec_version"] != CURRENT_DEC_VERSION:
            print(f"  WARNING   dec_version {c['dec_version']:<11} {p.name}: accepted; verified under v0.1 rules (no flow binding)")
    if run is not None and run["dec_version"] != CURRENT_DEC_VERSION:
        print(f"  WARNING   dec_version {run['dec_version']:<11} run.dec.json: accepted; verified under v0.1 rules (no flow binding)")

    prev = "genesis"
    signed_ok = {}          # file name -> True when the member's signature verified against its issuer class
    for i, (p, c, k) in enumerate(members, 1):
        if c["chain"]["position"] != i:
            fail(p.name, "chain-broken", f"chain.position {c['chain']['position']} is not contiguous (expected {i})")
        if c["chain"]["prev"] != prev:
            fail(p.name, "chain-broken", f"chain.prev mismatch (expected {prev[:23]}…)")
        if k == "step" and c["subject"]["class"] in ("ND1", "ND2", "ND3") and "model" not in c["environment"]:
            fail(p.name, "structural-invalid", f"class {c['subject']['class']} requires environment.model")
        key, why = resolve(c, ISSUER_CLASS[k])
        if key is None:
            fail(p.name, "signature-invalid", why)
        elif not verify_signature(c, key):
            fail(p.name, "signature-invalid", "signature invalid")
        else:
            signed_ok[p.name] = True
        prev = cert_digest(c)

    if run is not None:
        rkey, rwhy = resolve(run, "keys")
        if rkey is None:
            fail("run.dec.json", "signature-invalid", rwhy)
        elif not verify_signature(run, rkey):
            fail("run.dec.json", "signature-invalid", "signature invalid")
        if run["head"] != prev:
            fail("run.dec.json", "chain-broken", "head does not match the final chain member's digest")
        manifest = run["manifest"]["steps"]
        if len(manifest) != len(steps):
            fail("run.dec.json", "chain-broken", f"manifest lists {len(manifest)} step(s); {len(steps)} step certificate(s) loaded")
        for m, (p, c) in zip(manifest, steps):
            if m["cert_digest"] != cert_digest(c) or m["step_id"] != c["subject"]["step_id"] \
                    or m["class"] != c["subject"]["class"]:
                fail("run.dec.json", "chain-broken", f"manifest entry mismatch for {m['step_id']}")
        for p, c, k in members:
            if c["subject"]["run_id"] != run["subject"]["run_id"]:
                fail(p.name, "chain-broken",
                     f"subject.run_id '{c['subject']['run_id']}' != run certificate run_id '{run['subject']['run_id']}'")
        spawned = [ch for p, c in steps for ch in c.get("children", [])]
        if spawned != (run["manifest"].get("children") or []):
            fail("run.dec.json", "chain-broken",
                 f"manifest children[] ({len(run['manifest'].get('children') or [])}) does not aggregate the spawning step "
                 f"certificates' children[] ({len(spawned)})")

    # ---- 1b. flow binding ----
    bound = [(p, c) for p, c in steps if "flow" in c["subject"]]
    binding_summary = "no subject.flow on any certificate (unbound run; step 1b not applicable)"
    resolved_flow = None   # (path, doc) of the run's declared flow, when it resolved
    if bound or (run is not None and ("flow" in run["subject"] or any("flow_step" in m for m in run["manifest"]["steps"]))):
        internal_ok = True
        for p, c in steps:
            s = c["subject"]
            if "flow" in s and s["step_id"] != s["flow"]["step"]:                              # FB1
                internal_ok = False
                fail(p.name, "flow-binding-mismatch",
                     f"(step-id) subject.step_id '{s['step_id']}' != subject.flow.step '{s['flow']['step']}'")
            if s.get("trace_id") and s["run_id"] != s["trace_id"]:                            # FB2
                note("explicit-run-id", p.name,
                     f"run_id '{s['run_id']}' differs from trace_id '{s['trace_id']}' (asserts a declared explicit run id; not a failure)")
        if run is not None:                                                                    # FB3
            rs = run["subject"]
            if bound and "flow" not in rs:
                internal_ok = False
                fail("run.dec.json", "flow-binding-mismatch",
                     "(run-binding) step certificates carry subject.flow but the run certificate does not")
            if "flow" in rs and not bound and steps:
                internal_ok = False
                fail("run.dec.json", "flow-binding-mismatch",
                     "(run-binding) run certificate carries subject.flow but no step certificate does")
            if "flow" in rs and not steps:                     # an empty manifest (erratum 2026-11-05): the binding
                for p, c, k in members:                        # carriers are the evidence members the run closed over
                    s = c["subject"]
                    if k != "step" and "flow" in s and (s["flow"]["id"], s["flow"]["version"]) != (rs["flow"]["id"], rs["flow"]["version"]):
                        internal_ok = False
                        fail(p.name, "flow-binding-mismatch",
                             f"(run-binding) subject.flow {s['flow']['id']}@{s['flow']['version']} != run certificate's "
                             f"{rs['flow']['id']}@{rs['flow']['version']}")
            if rs.get("trace_id") and rs["run_id"] != rs["trace_id"]:
                note("explicit-run-id", "run.dec.json",
                     f"run_id '{rs['run_id']}' differs from trace_id '{rs['trace_id']}' (asserts a declared explicit run id; not a failure)")
            for m, (p, c) in zip(run["manifest"]["steps"], steps):
                s = c["subject"]
                if "flow" in rs and "flow" in s and (s["flow"]["id"], s["flow"]["version"]) != (rs["flow"]["id"], rs["flow"]["version"]):
                    internal_ok = False
                    fail(p.name, "flow-binding-mismatch",
                         f"(run-binding) subject.flow {s['flow']['id']}@{s['flow']['version']} != run certificate's "
                         f"{rs['flow']['id']}@{rs['flow']['version']}")
                if "trace_id" in rs and s.get("trace_id") != rs["trace_id"]:
                    internal_ok = False
                    fail(p.name, "flow-binding-mismatch",
                         f"(run-binding) subject.trace_id {s.get('trace_id')} != run certificate's {rs['trace_id']}")
                if ("flow_step" in m) != ("flow" in s):
                    internal_ok = False
                    fail("run.dec.json", "flow-binding-mismatch",
                         f"(run-binding) manifest entry {m['step_id']} {'has' if 'flow_step' in m else 'lacks'} flow_step "
                         f"but its certificate {'lacks' if 'flow_step' in m else 'has'} subject.flow")
                elif "flow_step" in m and m["flow_step"] != s["flow"]["step"]:
                    internal_ok = False
                    fail("run.dec.json", "flow-binding-mismatch",
                         f"(run-binding) manifest entry {m['step_id']} flow_step '{m['flow_step']}' != certificate's subject.flow.step '{s['flow']['step']}'")
        internal = "internal FB1-FB3 passed" if internal_ok else "internal FB1-FB3 FAILED"
        if registry is None:                                                                   # FB4
            binding_summary = f"{internal}; registry half FB4 UNCHECKED (no --flow-registry and no resolvable bundle flow_registries[] entry)"
        else:
            declared_ok = True
            for p, c in bound:
                f = c["subject"]["flow"]
                hit, why = resolve_flow(registry, f["id"], f["version"])
                if hit is None:
                    declared_ok = False
                    fail(p.name, "flow-binding-mismatch", f"(flow-not-found) {why}")
                    continue
                fpath, fdoc = hit
                step = declared_step(fdoc, f["step"])
                if step is None:
                    declared_ok = False
                    fail(p.name, "flow-binding-mismatch",
                         f"(flow-not-found) flow {f['id']}@{f['version']} declares no step '{f['step']}'")
                    continue
                klass = c["subject"]["class"]
                dmethod = step.get("method") if isinstance(step.get("method"), dict) else {}
                ddigest, dclass = dmethod.get("digest"), step.get("nd_class")
                if ddigest:
                    if c["method"]["digest"] != ddigest:
                        declared_ok = False
                        fail(p.name, "flow-binding-mismatch",
                             f"(method-digest) method.digest {c['method']['digest'][:19]}… != declared {ddigest[:19]}… "
                             f"for {f['id']}@{f['version']}/{f['step']} (binding B5)")
                elif klass in REPLAYABLE and dclass in REPLAYABLE:
                    declared_ok = False
                    fail(p.name, "flow-binding-mismatch",
                         f"(method-digest) declared step {f['step']} claims {dclass} but carries no method.digest")
                if dclass:
                    if ND_ORDER[klass] < ND_ORDER[dclass]:
                        declared_ok = False
                        fail(p.name, "flow-binding-mismatch",
                             f"(class) issued class {klass} is more deterministic than declared {dclass} for {f['id']}@{f['version']}/{f['step']}")
                    elif ND_ORDER[klass] > ND_ORDER[dclass]:
                        note("class-downgrade", p.name, f"declared {dclass}, issued {klass} (less deterministic; informational)")
            if run is not None and "flow" in run["subject"]:
                rf = run["subject"]["flow"]
                hit, why = resolve_flow(registry, rf["id"], rf["version"])
                if hit is None:
                    declared_ok = False
                    fail("run.dec.json", "flow-binding-mismatch", f"(flow-not-found) {why}")
                else:
                    resolved_flow = hit
            binding_summary = f"{internal}; registry half FB4 {'passed' if declared_ok else 'FAILED'} against {', '.join(registry_sources)}"
    for msg in registry_notes:
        print(f"  NOTE      registry               {msg}")

    # ---- 3. disclosure + 4. ND0 replay + per-step verdict ----
    for p, c in steps:
        sid, klass = c["subject"]["step_id"], c["subject"]["class"]
        stem = disclosure_stem(p, c, disclose)
        try:
            in_ok, in_payload = check_commitment(c["inputs"], disclose / f"{stem}-inputs.json")
            out_ok, out_payload = check_commitment(c["outputs"], disclose / f"{stem}-outputs.json")
        except (ValueError, KeyError, rfc8785.CanonicalizationError) as e:
            fail(p.name, "disclosed-mismatch", f"disclosure files unreadable ({str(e)[:60]})")
            in_ok = out_ok = in_payload = out_payload = None
        for label, ok in (("inputs", in_ok), ("outputs", out_ok)):
            if ok is False:
                fail(p.name, "disclosed-mismatch", f"disclosed {label} do not match commitment")

        verdict = "verified-attested"
        hosted = c["method"].get("kind", "artifact") == "hosted"
        hosted_txt = ""
        if hosted:
            # a hosted method is attested by configuration provenance and never replayed (spec/01 "Hosted
            # set-bounded methods"): validate the configuration record's digest when the record is disclosed
            if klass == "ND1" and c["evidence"]["type"] != "configuration_record":
                fail(p.name, "structural-invalid",
                     f"ND1 with method.kind hosted requires evidence.type configuration_record, not {c['evidence']['type']}")
            record_file = methods_dir / (c["method"]["ref"].split("/")[-1] + f"-{c['method']['version']}.json")
            if record_file.exists():
                if sha(record_file.read_bytes()) != c["method"]["digest"]:
                    fail(p.name, "disclosed-mismatch", "configuration record digest mismatch — the disclosed record is not the certified configuration")
                hosted_txt = "  kind=hosted (configuration record digest validated; no replay)"
            else:
                hosted_txt = "  kind=hosted (configuration record not disclosed; no replay)"
        if klass == "ND0" and in_payload is not None and not hosted:
            method_file = methods_dir / (c["method"]["ref"].split("/")[-1] + f"-{c['method']['version']}.json")
            if not method_file.exists():
                fail(p.name, "disclosed-mismatch", f"ND0 method artifact not found for replay ({method_file.name})")
            else:
                mbytes = method_file.read_bytes()
                if sha(mbytes) != c["method"]["digest"]:
                    fail(p.name, "disclosed-mismatch", "method digest mismatch — artifact is not the certified version")
                else:
                    try:
                        replayed = execute_method(json.loads(mbytes), in_payload)
                    except (ValueError, KeyError, TypeError) as e:
                        fail(p.name, "disclosed-mismatch", f"replay failed ({str(e)[:60]})")
                        replayed = None
                    if replayed is not None:
                        if out_payload is not None and replayed != out_payload:
                            fail(p.name, "disclosed-mismatch", "replay output != disclosed output")
                        else:
                            verdict = "verified-replayed"
        if p.name in verdicts:
            continue
        verdicts[p.name] = verdict
        flow_txt = ""
        if "flow" in c["subject"]:
            f = c["subject"]["flow"]
            flow_txt = f"  flow={f['id']}@{f['version']}/{f['step']}"
        attempt_txt = f"  attempt={c['subject']['attempt_id']}" if "attempt_id" in c["subject"] else ""
        print(f"  {verdict:<18} {sid}  class={klass}  method={c['method']['ref']}@{c['method']['version']}{flow_txt}{attempt_txt}{hosted_txt}")
    for p, c, k in evidence:
        if p.name in verdicts:
            continue
        s_ = c["subject"]
        if k == "completion":
            print(f"  completion         {s_['step_id']}  status={c['status']}  attempt={s_.get('attempt_id', '-')}"
                  f"  {p.name}" + ("  external_ref committed" if "external_ref_commitment" in c else ""))
        elif k == "authorization":
            dec = c["decision"]
            print(f"  authorization      {s_['step_id']}  decision={dec['decision']}  attempt={s_.get('attempt_id', '-')}"
                  f"  {p.name}  policy_version={dec['policy_version'][:19]}…  as_of={dec['as_of']}"
                  + (f"  expiry={dec['expiry']}" if "expiry" in dec else "")
                  + ("  cites approval" if "approval_ref" in dec else ""))

    print(f"flow binding (step 1b): {binding_summary}")

    # ---- 1c. reference integrity (spec/01 "Claims manifest", verification step 1c) ----
    claims_summary = "no claims[] on any certificate (step 1c not applicable)"
    manifests = [(p, c) for p, c in steps if "claims" in c]
    if manifests:
        checked = unchecked = 0
        for p, c in manifests:
            pos = c["chain"]["position"]
            for n, claim in enumerate(c["claims"], 1):
                ref, path = claim["ref"], claim["ref"].get("path")
                label = f"claim {n} ({claim['kind']} on {ref['step_id']}{path or ''})"
                targets = [(q, d) for q, d in steps if d["subject"]["step_id"] == ref["step_id"]]
                if not targets:
                    finding("claim-unreferenced", p.name, f"{label}: no step certificate or attestation for "
                            f"'{ref['step_id']}' in this run's chain (evidence artifacts are not valid targets)")
                    continue
                earlier = [(q, d) for q, d in targets if d["chain"]["position"] < pos]
                if not earlier:
                    finding("claim-order", p.name, f"{label}: '{ref['step_id']}' (position "
                            f"{targets[0][1]['chain']['position']}) does not precede the claiming step (position {pos})")
                    continue
                q, target = earlier[-1]                      # the nearest preceding certificate for that step
                if path is None:
                    if claim["commitment"] != target["outputs"]["commitment"]:
                        finding("claim-commitment-mismatch", p.name, f"{label}: commitment {claim['commitment'][:19]}… != "
                                f"the referenced certificate's outputs.commitment {target['outputs']['commitment'][:19]}…")
                    checked += 1
                    continue
                payload, salt = disclosed_field(disclose / f"{disclosure_stem(q, target, disclose)}-outputs.json", path)
                if payload is None:
                    unchecked += 1
                    note("claim-unchecked", p.name, f"{label}: path-level claim; the field is not disclosed (no salt for {path})")
                    continue
                try:
                    recomputed = field_commitment(payload, path, salt)
                except (KeyError, IndexError, ValueError, rfc8785.CanonicalizationError):
                    finding("claim-commitment-mismatch", p.name, f"{label}: {path} does not resolve in the disclosed output")
                    checked += 1
                    continue
                if recomputed != claim["commitment"]:
                    finding("claim-commitment-mismatch", p.name, f"{label}: commitment {claim['commitment'][:19]}… != "
                            f"the disclosed field's commitment {recomputed[:19]}…")
                checked += 1
        claims_summary = (f"{sum(len(c['claims']) for _, c in manifests)} claim(s) on {len(manifests)} certificate(s): "
                          f"{checked} checked, {unchecked} UNCHECKED (path-level without disclosure), "
                          f"{sum(1 for k, _, _ in findings if k.startswith('claim-'))} finding(s)")
    print(f"claims (step 1c): {claims_summary}")

    # ---- 1d. effect evidence (spec/01 "Verification step 1d") ----
    flow_doc = resolved_flow[1] if resolved_flow is not None else None

    def declared(c):
        f = c["subject"].get("flow")
        return declared_step(flow_doc, f["step"]) if (flow_doc is not None and f) else None

    completions = [(p, c) for p, c, k in members if k == "completion"]
    by_pos = {c["chain"]["position"]: (p, c, k) for p, c, k in members}
    named_by_evidence = {c["subject"]["step_id"] for p, c, k in members if k != "step"}
    effect_steps = []
    for p, c in steps:
        decl = declared(c)
        if "idempotency_key_commitment" in c["subject"] or (decl is not None and decl.get("effect") is True) \
                or c["subject"]["step_id"] in named_by_evidence:
            effect_steps.append((p, c))
    effect_summary = "no effect step in this run (step 1d not applicable)"
    authorizations = [(p, c) for p, c, k in members if k == "authorization"]
    max_age = (flow_doc.get("spec") or {}).get("max_decision_age_s") if flow_doc is not None else None
    # (c) grants and children (bindings B13, B14) — independent of effect steps
    grant_parts = []
    carriers = [(p, c) for p, c, k in members if k in ("step", "authorization")]
    grants = [c["subject"]["task_grant_commitment"] for p, c in carriers if "task_grant_commitment" in c["subject"]]
    if grants:
        run_grant = grants[0]                                           # the first in chain order is the run's
        for p, c, k in members:
            g = c["subject"].get("task_grant_commitment")
            if k in ("step", "authorization") and g is None:
                fail(p.name, "flow-binding-mismatch", f"(grant) the run executes under task grant {run_grant[:19]}… but this "
                     f"{'certificate' if k == 'step' else 'authorization evidence'} carries no task_grant_commitment (binding B13)")
            elif g is not None and g != run_grant:
                fail(p.name, "flow-binding-mismatch", f"(grant) task_grant_commitment {g[:19]}… != the run's {run_grant[:19]}… "
                     "(binding B13: one grant per run)")
        grant_parts.append(f"(c) grant agreement (B13) checked on {len(carriers)} member(s)")
    else:
        grant_parts.append("(c) grants: no task_grant_commitment on any member")
    children_ok = None
    children = (run["manifest"].get("children") or []) if run is not None else []
    cancelled = run is not None and run["manifest"].get("termination") == "cancelled"
    cancel_s = (flow_doc.get("spec") or {}).get("cancel_propagation_s") if flow_doc is not None else None
    if cancelled and children:
        if runs is None:
            grant_parts.append(f"(c) children: {len(children)} child run(s) of a cancelled parent; cancellation propagation (B14) "
                               "UNCHECKED (no --runs-dir)")
        elif not isinstance(cancel_s, (int, float)):
            grant_parts.append(f"(c) children: {len(children)} child run(s) of a cancelled parent; cancellation propagation (B14) "
                               "UNCHECKED (no declaration of cancel_propagation_s)")
        else:
            t0_text = run["manifest"].get("terminated_at") or run["issued_at"]
            t0 = parse_ts(t0_text)
            deadline = t0 + timedelta(seconds=cancel_s)
            children_ok = True
            for ch in children:
                hit = runs.get(ch["run_id"])
                if hit is None:
                    children_ok = False
                    finding("cancellation-not-propagated", "run.dec.json",
                            f"child run {ch['run_id']} has no run certificate in --runs-dir (still open, or not supplied) "
                            f"within {cancel_s} s of the parent's cancellation at {t0_text}")
                    continue
                cp, child = hit
                errs = list(validator.iter_errors(child))
                ckey, cwhy = resolve(child, "keys")
                if errs or ckey is None or not verify_signature(child, ckey):
                    children_ok = False
                    finding("cancellation-not-propagated", "run.dec.json",
                            f"child run {ch['run_id']} ({cp}): its run certificate does not verify "
                            f"({'schema' if errs else cwhy or 'signature invalid'}); its termination is not evidence")
                    continue
                term = child["manifest"].get("termination")
                closed = parse_ts(child["issued_at"])
                if term not in ("cancelled", "completed"):
                    children_ok = False
                    finding("cancellation-not-propagated", "run.dec.json",
                            f"child run {ch['run_id']} has termination {term or 'unrecorded'} (needs cancelled | completed; binding B14)")
                elif closed > deadline:
                    children_ok = False
                    finding("cancellation-not-propagated", "run.dec.json",
                            f"child run {ch['run_id']} closed ({term}) at {child['issued_at']}, after the parent's cancellation "
                            f"{t0_text} + cancel_propagation_s {cancel_s} (binding B14)")
                else:
                    print(f"  child              {ch['run_id']}  termination={term}  closed={child['issued_at']}  ({cp})")
            grant_parts.append(f"(c) children: {len(children)} child run(s) of a cancelled parent checked against "
                               f"cancel_propagation_s {cancel_s} (B14)")
    elif children:
        grant_parts.append(f"(c) children: {len(children)} child run(s); parent not cancelled (B14 not applicable)")
    if effect_steps:
        parts = []
        cited = {}                                             # effect certificate file -> (file, record) found in (a)
        # (a) authorization (binding B10 first half, B16)
        stale_checked = 0
        for p, c in effect_steps:
            sid, key, attempt = effect_ident(c)
            pos = c["chain"]["position"]
            mine = [(q, d) for q, d in authorizations if d["chain"]["position"] < pos
                    and (effect_ident(d) == (sid, key, attempt) if key else d["subject"]["step_id"] == sid)]
            if not mine:
                finding("effect-without-authorization", p.name,
                        f"effect step {sid}" + (f" attempt {attempt}" if attempt else "") +
                        " is not preceded by authorization evidence for the same key and attempt (binding B10)")
                continue
            q, rec = mine[-1]                                  # the nearest preceding decision for this action
            dec = rec["decision"]
            cited[p.name] = (q, rec)
            if dec["decision"] != "allow":
                finding("effect-without-authorization", p.name,
                        f"the nearest preceding decision for {sid} ({q.name}) is deny"
                        + (f", reason {dec['reason']!r}" if dec.get("reason") else "") + "; a certificate followed it")
                continue
            if rec["intended_inputs"]["commitment"] != c["inputs"]["commitment"]:
                finding("effect-without-authorization", p.name,
                        f"the allow for {sid} ({q.name}) commits to intended inputs "
                        f"{rec['intended_inputs']['commitment'][:19]}… but the certificate's inputs.commitment is "
                        f"{c['inputs']['commitment'][:19]}… (the action changed after the decision)")
                continue
            if not signed_ok.get(q.name):
                finding("effect-without-authorization", p.name,
                        f"the allow for {sid} ({q.name}) did not verify against a policy_authorities[] key")
                continue
            issued = parse_ts(c["issued_at"])
            if "expiry" in dec and parse_ts(dec["expiry"]) < issued:
                finding("authorization-expired", p.name,
                        f"the decision's expiry {dec['expiry']} is before the certificate's issued_at {c['issued_at']}")
            if isinstance(max_age, (int, float)):
                stale_checked += 1
                if parse_ts(dec["as_of"]) < issued - timedelta(seconds=max_age):
                    finding("authorization-stale", p.name,
                            f"the decision's as_of {dec['as_of']} is older than issued_at {c['issued_at']} minus the "
                            f"declared max_decision_age_s {max_age} (binding B16)")
        parts.append(f"(a) authorization checked on {len(effect_steps)} effect step(s)"
                     + (f"; freshness (B16) checked against max_decision_age_s {max_age}" if isinstance(max_age, (int, float))
                        else "; freshness (B16) UNCHECKED (no declaration of max_decision_age_s)"))
        # (b) approval (bindings B11, B15; the approval's validity window)
        citing = [(p, c, cited[p.name]) for p, c in effect_steps if p.name in cited and "approval_ref" in cited[p.name][1]["decision"]]
        if not citing:
            parts.append("(b) approval: no decision cites a human_approval")
        elif not approvals_dir.is_dir():
            parts.append(f"(b) approval UNCHECKED ({len(citing)} decision(s) cite a human_approval; no approvals directory: "
                         f"pass --approvals)")
        else:
            bundle_keys = {k["key_id"] for k in (bundle or {}).get("keys", []) or []}
            for p, c, (q, rec) in citing:
                ref = rec["decision"]["approval_ref"]
                fp = approvals_dir / f"{ref.split(':', 1)[1]}.json"
                sid = c["subject"]["step_id"]
                if not fp.exists():
                    finding("sod-violation", p.name, f"approval {ref[:19]}… cited by {q.name} is not supplied in {approvals_dir}")
                    continue
                try:
                    appr = json.loads(fp.read_text())
                except (ValueError, UnicodeDecodeError):
                    finding("sod-violation", p.name, f"approval {fp.name} is not valid JSON")
                    continue
                errs = list(validator.iter_errors(appr)) if isinstance(appr, dict) else [True]
                if errs or appr.get("kind") != "attestation" or appr.get("type") != "human_approval":
                    finding("sod-violation", p.name, f"approval {fp.name} is not a human_approval attestation")
                    continue
                if cert_digest(appr) != ref:
                    finding("sod-violation", p.name, f"approval {fp.name} digest {cert_digest(appr)[:19]}… != approval_ref {ref[:19]}…")
                    continue
                akid = appr["issuer"]["key_id"]
                akey, awhy = resolve(appr, "approvers")
                if akid in bundle_keys or akid == c["issuer"]["key_id"]:
                    finding("sod-violation", p.name, f"approval {fp.name} is signed with issuing key {akid} (an approver key is "
                            "never the key that issues the step certificate; binding B11)")
                elif akey is None:
                    finding("sod-violation", p.name, f"approval {fp.name}: {awhy}")
                elif not verify_signature(appr, akey):
                    finding("sod-violation", p.name, f"approval {fp.name}: signature invalid against approver key {akid}")
                else:
                    print(f"  approval           {sid}  approver={appr['issuer']['id']}/{akid}  {fp.name}  "
                          f"valid {appr['validity']['not_before']}..{appr['validity']['not_after']}")
                if appr["intended_action"]["commitment"] != c["inputs"]["commitment"]:
                    finding("approval-payload-mismatch", p.name,
                            f"approval {fp.name} commits to intended action {appr['intended_action']['commitment'][:19]}… but the "
                            f"certificate's inputs.commitment is {c['inputs']['commitment'][:19]}… (binding B15: the input "
                            "changed after approval)")
                issued = parse_ts(c["issued_at"])
                v = appr["validity"]
                if not (parse_ts(v["not_before"]) <= issued <= parse_ts(v["not_after"])):
                    finding("authorization-expired", p.name,
                            f"the certificate's issued_at {c['issued_at']} lies outside the approval's validity "
                            f"{v['not_before']}..{v['not_after']}")
            parts.append(f"(b) approval checked on {len(citing)} decision(s); method_correctness inequality (B11) UNCHECKED "
                         "(no such attestations are supplied)")
        # (d) completion and attempts (binding B10 second half, B17)
        for p, c in effect_steps:
            sid, key, attempt = effect_ident(c)
            pos = c["chain"]["position"]
            mine = [(q, d) for q, d in completions if effect_ident(d) == (sid, key, attempt) and d["chain"]["position"] > pos]
            entry = None
            if run is not None:
                for m, (q, d) in zip(run["manifest"]["steps"], steps):
                    if q == p:
                        entry = m
            if not mine and not (entry and "completion" in entry):
                note("completion-missing", p.name,
                     f"effect step {sid}" + (f" attempt {attempt}" if attempt else "") +
                     " has no completion evidence after it and the manifest entry carries no completion: none")
            elif entry and "completion" in entry and mine:
                fail("run.dec.json", "chain-broken",
                     f"manifest entry {sid} records completion: none although completion evidence follows the "
                     f"certificate ({mine[0][0].name})")
            if attempt is not None and attempt > 1:
                prior = [d for q, d in completions if effect_ident(d) == (sid, key, attempt - 1) and d["chain"]["position"] < pos]
                good = [d for d in prior if d["status"] in COMPLETION_OK_FOR_RETRY]
                if not good:
                    seen = ", ".join(sorted({d["status"] for d in prior})) or "none"
                    finding("retry-without-reconciliation", p.name,
                            f"attempt {attempt} of {sid} is not preceded by a completion for attempt {attempt - 1} with "
                            f"status failed | reconciled (binding B17; completions seen for attempt {attempt - 1}: {seen})")
        parts.append(f"(d) completion/attempts checked on {len(effect_steps)} effect step(s)")
        effect_summary = "; ".join(parts)
    # (a), continued — an allow that no step certificate follows (erratum 2026-11-05): the step did not run after
    # its authorization (cancelled, or the run closed first). Informational: the chain is intact and the external
    # effect is not evidenced either way. A deny followed by nothing is the refusal honoured and is not noted.
    unconsumed = 0
    for q, d in authorizations:
        if d["decision"]["decision"] != "allow":
            continue
        sid, key, attempt = effect_ident(d)
        followed = [c for p, c in steps if c["chain"]["position"] > d["chain"]["position"]
                    and (effect_ident(c) == (sid, key, attempt) if key else c["subject"]["step_id"] == sid)]
        if not followed:
            unconsumed += 1
            note("authorization-unconsumed", q.name,
                 f"allow for {sid}" + (f" attempt {attempt}" if attempt else "") +
                 " is not followed by a step certificate for the same key and attempt: the step did not run after "
                 "its authorization (cancelled, or the run closed first); the external effect is not evidenced either way")
    if unconsumed:
        if not effect_steps:
            effect_summary = "no effect step certificate in this run"
        effect_summary += f"; (a) {unconsumed} authorization(s) not followed by a certificate (noted)"
    print(f"effect evidence (step 1d): {effect_summary}")
    print(f"grants and children (step 1d(c)): {'; '.join(grant_parts)}")

    # ---- 5. verdict ----
    rc = 0
    run_id = run["subject"]["run_id"] if run is not None else "?"
    found = f"{len(findings)} finding(s) from steps 1c/1d: " + ", ".join(sorted({k for k, _, _ in findings}))
    if failures:
        weakest = min(verdicts.values(), key=VERDICT_ORDER.index)
        print(f"\nRUN VERDICT: FAILED ({len(failures)} finding(s); weakest step verdict: {weakest})"
              + (f"; also {found}" if findings else ""))
        rc = 1
    elif findings:
        print(f"\nRUN VERDICT: NOT CLEAN — evidence verified (run {run_id}, {len(steps)} steps, chain intact, "
              f"all signatures valid); {found}")
        rc = EXIT_FINDINGS
    else:
        print(f"\nRUN VERDICT: verified — run {run_id}, {len(steps)} steps, chain intact, all signatures valid")

    # ---- conformance reading: after, and apart from, the evidence verdict ----
    if run is not None and "flow" in run["subject"]:
        print("\nCONFORMANCE READING (binding B6; reported apart from the evidence verdict, which it never changes)")
        rf = run["subject"]["flow"]
        if resolved_flow is None:
            why = "no flow registry supplied" if registry is None else "the declared flow did not resolve (see findings)"
            print(f"  flow:     {rf['id']}@{rf['version']}")
            print(f"  reading:  not available — {why}")
        else:
            fpath, fdoc = resolved_flow
            man = run["manifest"]
            realized = [{"step_id": m["step_id"], "flow_step": m.get("flow_step"), "via": m.get("via"),
                         "key": c["subject"].get("idempotency_key_commitment"), "attempt": c["subject"].get("attempt_id")}
                        for m, (p, c) in zip(man["steps"], steps)]
            result = conformance_reading(fdoc, realized, outcome=man.get("outcome"), termination=man.get("termination"),
                                         children_ok=children_ok)
            print(f"  flow:     {rf['id']}@{rf['version']}  ({fpath})")
            print(f"  realized: {realized_text(result)}")
            recorded = []
            if "outcome" in man:
                recorded.append(f"outcome: {man['outcome']}")
            if "termination" in man:
                recorded.append(f"termination: {man['termination']}" + (f" at {man['terminated_at']}" if "terminated_at" in man else ""))
            print(f"  manifest: {'  '.join(recorded) if recorded else 'no outcome / termination recorded (the outcome and latch rules have nothing to read; not passed)'}")
            if result["degraded"]:
                print(f"  degraded: {'; '.join(result['degraded'])}  (declared degradation paths taken; convergent by declaration)")
            for n in result["notes"]:
                print(f"  note:     {n}")
            print(f"  reading:  {format_reading(result)}")
            if result["reading"] in ("divergent", "failed-run") and result["absent"]:
                print(f"  also absent (declared, not run): {' '.join(result['absent'])}")
            if args.require_convergent and result["reading"] != "convergent" and rc == 0:
                print("  --require-convergent: exit 2 (evidence verdict unchanged)")
                rc = 2
    return rc


if __name__ == "__main__":
    sys.exit(main())
