#!/usr/bin/env python3
"""DEC runtime adapter (S4; software 0.3.0-dev; ADR-0001, ADR-0004, ADR-0005).

A runtime-neutral library any agent runtime calls at its step boundaries.
The paper's adoption claim (§3) is that the certificate layer is a wrapper
at step boundaries, not a new runtime; this module is that wrapper. It
owns the things an issuing authority does not: the commitments (JCS +
per-field salts, the `salted_commitment` scheme of dec_authority), the
disclosure store beside the chain, the member files of one run, and the
calls into `Authority.issue_step / authorize_step / complete_step /
issue_run`. It never decides policy: authorization evidence comes from a
caller-supplied **policy callable** that returns the policy-decision
record's fields; the adapter records the decision, it does not make one
(paper §4.6.1).

    rec = Recorder(authority, out_dir, flow={"id": ..., "version": ...})
    outputs, cert = rec.step("s4", limits_check, inputs, klass="ND0")
    result = rec.effect("s6", notify, inputs, policy=policy, idempotency_key=key, attempts_max=3)
    rec.close(outcome="allow", termination="completed", via={})

What the adapter guarantees: every member it writes went through the
authority's gate (chain fields are the authority's, never the caller's);
every file name follows the example generator's layout, so
`dec-verify --dir <out_dir>` reads the run unchanged; a refusal
(`PolicyError`) is surfaced to the caller and kept in `refusals`, never
swallowed or downgraded. What it does not do: it does not make a step
correct, a decision right or an effect happen — it records that a step ran
with these commitments and that a decision was obtained before an effect
step ran. The one rule it adds beyond the gate (ADR-0005): the callable of
an effect step is not executed after a `deny` — the gate would withhold
the certificate anyway; the adapter withholds the execution, because a
certificate rule cannot reach a side effect that already happened.

Keys stay file-grade in this release (ADR-0004): `KeyProvider` is the seam
a KMS-backed authority implements; nothing here touches a private key.

File layout of one run directory (the verifier's expectations):
  step-<sid>[.attempt-<n>][.<position>].dec.json   step certificates
  authorization-<sid>[.attempt-<n>][.<decision>|.<position>].dec.json
  completion-<sid>[.attempt-<n>][.<status>|.<position>].dec.json
  run.dec.json, trust-bundle.json
  disclosure/<stem>-inputs.json, disclosure/<stem>-outputs.json (payload + salt; `fields` for path-level claims)
  approvals/<sha256 hex>.json (a cited human_approval)
"""
import copy
import json
import math
import pathlib
import secrets
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dec_authority import (Authority, PolicyError, cert_digest, declared_step, jcs, now_iso,  # noqa: E402
                           salted_commitment, sha)
from verify_dec import resolve_pointer  # noqa: E402

AGENT_VERSION = "agent-dec-runtime/0.3.0-dev"
DEFAULT_EVIDENCE = {"ND0": "replay_recipe", "ND1": "selection_record", "ND2": "conformance_report",
                    "ND3": "conformance_report"}
DET_PROFILE = "det-runtime-profile-1"


# ---------- signals a step callable may raise, and what it may return ----------
class AdapterError(ValueError):
    """Misuse of the adapter that no certificate could record honestly: a
    non-JSON payload, a step without a method, an effect step executed
    without a decision. Raised before anything is issued."""


class StepFailed(Exception):
    """Raised by a step callable to report that the step failed in a way the
    flow may degrade from (on_fail). `report` is the component's failure
    report (default {"error": message}); `outputs` is what the step
    commits to as its output — by default the report (the degraded
    example's s5 attests its failed render that way), or, for an effect
    step whose computation succeeded and whose action failed, the computed
    outputs (an ND0 effect step stays replayable that way; the report goes
    on the completion). The default is refused for an ND0 step: a report is
    not the method's output and would not replay (erratum 2026-11-05;
    `Recorder._replayable_failure`). After the certificate is issued the
    exception is re-raised with `cert` attached, so a runner can take the
    declared edge."""

    def __init__(self, message: str = "step failed", outputs: Optional[dict] = None, report: Optional[dict] = None):
        super().__init__(message)
        self.message = message
        self.report = report if report is not None else {"error": message}
        self.outputs_supplied = outputs is not None
        self.outputs = outputs if outputs is not None else self.report
        self.cert = None


class Timeout(Exception):
    """Raised by an effect step's callable when the result is ambiguous — a
    timeout, a lost response. The completion is recorded `unknown`: a
    timeout is not evidence that a write failed (paper §4.6.4). `outputs`,
    when given, is what the step computed before the ambiguity (committed as
    the step's output); `report` is what the completion commits to."""

    def __init__(self, message: str = "timeout", outputs: Optional[dict] = None, report: Optional[dict] = None):
        super().__init__(message)
        self.message = message
        self.outputs = outputs
        self.report = report if report is not None else {"error": message}


class Cancelled(Exception):
    """Raised by a step callable (or injected by the host) to end the run with
    termination cancelled. No certificate is issued for the interrupted step."""


class StepResult(dict):
    """What a step callable may return instead of a plain outputs dict: the
    outputs (this mapping — the only thing committed) plus control a runner
    reads and never commits: `to` (the declared successor to take when the
    step declares several), `outcome` (the declared outcome a terminal step
    ends the run in) and `external_ref` (the reference an external system
    returned for an effect, committed separately on the completion)."""

    def __init__(self, outputs=None, *, to: Optional[str] = None, outcome: Optional[str] = None,
                 external_ref=None):
        super().__init__(outputs or {})
        self.to, self.outcome, self.external_ref = to, outcome, external_ref


@dataclass
class PolicyRequest:
    """What the policy callable is asked about: `policy(request) -> dict` with
    the policy-decision record fields `decision` (allow | deny) and
    `policy_version` (required), and optionally `reason`, `limits`,
    `expiry`, `as_of`, `decision_id`, `approval` (a human_approval
    attestation to cite). The adapter records what comes back; how the
    decision is reached is not its business and not described here."""
    run_id: str
    step_id: str
    inputs: Any
    attempt: int
    idempotency_key: Optional[str] = None
    flow: Optional[dict] = None
    task_grant: Optional[str] = None


@dataclass
class Attempt:
    attempt: int
    authorization: dict
    decision: str
    status: str = "denied"          # denied | completed | failed | unknown (resolved by reconciliation when it answered)
    certificate: Optional[dict] = None
    completion: Optional[dict] = None
    reconciled: Optional[dict] = None
    outputs: Any = None


@dataclass
class EffectResult:
    """What Recorder.effect returns: every attempt with its evidence; `status`
    is the last attempt's (`denied` when the callable was never executed)."""
    step_id: str
    idempotency_key_commitment: str
    attempts: list = field(default_factory=list)

    @property
    def status(self) -> str:
        return self.attempts[-1].status if self.attempts else "denied"

    @property
    def outputs(self):
        return self.attempts[-1].outputs if self.attempts else None

    @property
    def certificate(self):
        return self.attempts[-1].certificate if self.attempts else None


# ---------- file-layout helpers (shared with the example generator, which imports them back) ----------
def dump(path: pathlib.Path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True))


def step_stem(sid: str, attempt) -> str:
    """File stem of a step certificate and its disclosure files: `<sid>` for
    attempt 1 (or no attempt), `<sid>.attempt-<n>` for a retry — the
    verifier's disclosure lookup follows the same rule."""
    return sid if attempt in (None, 1) else f"{sid}.attempt-{attempt}"


def unique(path: pathlib.Path, written: set, *suffixes) -> pathlib.Path:
    """`path` unless this run already wrote it; then `<stem>.<suffix>.dec.json`
    for the first free suffix (a second completion for one attempt:
    `.reconciled`). Stale files from an earlier generation are overwritten."""
    if path.name not in written:
        return path
    base = path.name[:-len(".dec.json")]
    for sfx in suffixes:
        cand = path.with_name(f"{base}.{sfx}.dec.json")
        if cand.name not in written:
            return cand
    raise SystemExit(f"no free file name for {path}")


def disclose_field(outputs_file: pathlib.Path, path: str) -> str:
    """Disclose one field of a committed output for a path-level claim: a
    per-field salt is added to the outputs disclosure file (`fields:
    {<pointer>: <salt>}`) and the field's commitment sha256(salt ‖
    JCS(field)) is returned (spec/01 "Claims manifest")."""
    d = json.loads(outputs_file.read_text())
    salt = secrets.token_hex(16)
    d.setdefault("fields", {})[path] = salt
    dump(outputs_file, d)
    return sha(salt.encode() + jcs(resolve_pointer(d["payload"], path)))


def require_json(value, where: str, _path: str = "") -> None:
    """The commitment scheme commits to JSON (RFC 8785). A value that is not
    plain JSON — an object, a set, bytes, a non-finite float — is an
    AdapterError naming where it sits, never str()'d silently."""
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise AdapterError(f"{where}{_path or '/'}: non-finite float {value!r} is not JSON")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise AdapterError(f"{where}{_path or '/'}: key {k!r} is not a string")
            require_json(v, where, f"{_path}/{k}")
        return
    if isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            require_json(v, where, f"{_path}/{i}")
        return
    raise AdapterError(f"{where}{_path or '/'}: {type(value).__name__} is not JSON; serialize it in the step's callable")


def plain(value):
    """A JSON-plain copy: StepResult (a dict subclass) and tuples become
    dict and list; everything else is deep-copied."""
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    return copy.deepcopy(value)


def method_map(directory) -> dict:
    """{digest: {profile, ref}} for every method artifact under `directory`
    — the map the authority's gate consults (its `method_registry`
    argument). A `calc.v0` document (it carries `method_kind`) is entered
    under the deterministic-runtime profile; a document without one is a
    hosted method's configuration record and is entered with profile
    `hosted` (gate 2j)."""
    root = pathlib.Path(directory)
    out = {}
    for fp in sorted(root.glob("*.json")):
        data = fp.read_bytes()
        try:
            doc = json.loads(data)
        except ValueError:
            continue
        if not isinstance(doc, dict):
            continue
        profile = DET_PROFILE if "method_kind" in doc else "hosted"
        out[sha(data)] = {"profile": profile, "ref": "methods/" + fp.stem.rsplit("-", 1)[0]}
    return out


# ---------- the recorder: one run, one directory, every member through the gate ----------
class Recorder:
    """Records one run: executes step callables at the caller's step
    boundaries, commits their inputs and outputs, issues every chain member
    through `authority` and writes the run directory the verifier reads.
    `flow` ({id, version}) binds every member to that declared flow (the
    step id is the flow step id); without it the run is unbound. `trace_id`
    defaults to a fresh W3C trace id and `run_id` equals it (binding FB2's
    default). `task_grant` (a digest) rides on every member (B13). `clock`
    stamps `terminated_at` at closure. `environment` is the default
    `{image_digest, runtime}` for steps that pass none."""

    def __init__(self, authority: Authority, out_dir, *, flow: Optional[dict] = None, trace_id: Optional[str] = None,
                 task_grant: Optional[str] = None, clock: Optional[Callable[[], str]] = None,
                 environment: Optional[dict] = None, agent_version: str = AGENT_VERSION):
        self.auth = authority
        self.out = pathlib.Path(out_dir)
        self.disclose = self.out / "disclosure"
        self.disclose.mkdir(parents=True, exist_ok=True)
        self.flow = {"id": flow["id"], "version": str(flow["version"])} if flow else None
        self.trace_id = trace_id or secrets.token_hex(16)
        self.run_id = self.trace_id
        self.task_grant = task_grant
        self.clock = clock or now_iso
        self.environment = environment
        self.agent_version = agent_version
        self.certs: list = []          # step certificates, in chain order
        self.members: list = []        # (file name, member) for every chain member
        self.refusals: list = []       # (step_id, reason, detail) — every PolicyError, as raised
        self.run: Optional[dict] = None
        self._intended: dict = {}      # (step_id, attempt) -> (commitment, salt) fixed by an authorization
        self._decisions: dict = {}     # (step_id, attempt) -> the latest decision record chained here
        self._keys: dict = {}          # (step_id, key) -> idempotency key commitment (shared by every attempt)

    # -- small accessors --
    @property
    def written(self) -> set:
        return {n for n, _ in self.members}

    def certificate(self, step_id: str) -> Optional[dict]:
        """The latest step certificate issued for `step_id` in this run."""
        return next((c for c in reversed(self.certs) if c["subject"]["step_id"] == step_id), None)

    def _fl(self, step_id: str):
        return {**self.flow, "step": step_id} if self.flow else None

    def _declared(self, step_id: str) -> Optional[dict]:
        if self.flow is None or not isinstance(self.auth.flows, dict):
            return None
        hits = self.auth.flows.get((self.flow["id"], self.flow["version"])) or []
        return declared_step(hits[0][1], step_id) if len(hits) == 1 else None

    def _write(self, member: dict, path: pathlib.Path):
        dump(path, member)
        self.members.append((path.name, member))

    def _refused(self, step_id: str, e: PolicyError):
        self.refusals.append((step_id, e.reason, e.detail))

    def _key(self, step_id: str, key: Optional[str]) -> Optional[str]:
        """The salted commitment to an idempotency key, computed once per
        (step, key) so every attempt and its evidence carry the same value
        (B10). The key itself is never written anywhere."""
        if key is None:
            return None
        if (step_id, key) not in self._keys:
            self._keys[(step_id, key)] = salted_commitment(key)[0]["commitment"]
        return self._keys[(step_id, key)]

    def intend(self, step_id: str, inputs, attempt: int = 1) -> dict:
        """Commit to an effect step's intended inputs once: an approval (H2),
        the authorization (H1) and the step certificate carry the same
        commitment under the same salt. Returns the commitment object an
        approver signs over as `intended_action`."""
        if (step_id, attempt) not in self._intended:
            require_json(inputs, f"{step_id} inputs")
            self._intended[(step_id, attempt)] = salted_commitment(plain(inputs))
        return self._intended[(step_id, attempt)][0]

    def field_commitment(self, step_id: str, path: str, attempt=None) -> str:
        """Disclose a field of a step's committed output for a path-level
        claim (H5); returns the field's commitment."""
        return disclose_field(self.disclose / f"{step_stem(step_id, attempt)}-outputs.json", path)

    # -- evidence and claims assembled from what the chain and the method map know --
    def _evidence(self, klass: str, method: dict, evidence_type, evidence_detail) -> dict:
        hosted = method.get("kind", "artifact") == "hosted"
        if evidence_type is None:
            evidence_type = "configuration_record" if (hosted and klass == "ND1") else DEFAULT_EVIDENCE[klass]
        detail: dict = {}
        if evidence_type == "replay_recipe":
            entry = self.auth.registry.get(method["digest"]) or {}
            detail = {"runtime_constraints": entry.get("profile", DET_PROFILE), "replay": "bit"}
        elif evidence_type == "configuration_record":
            detail = {"replay": "none", "record_digest": method["digest"]}
        detail.update(evidence_detail or {})
        return {"type": evidence_type, "detail": detail}

    def _claims(self, claims) -> list:
        """A claims manifest: entries carrying `commitment` pass verbatim (the
        verifier's step 1c checks them); an entry without one gets the
        commitment the chain holds — the referenced certificate's
        outputs.commitment, or, with `ref.path`, the disclosed field's."""
        out = []
        for claim in claims:
            c = copy.deepcopy(claim)
            if "commitment" not in c:
                ref = c["ref"]
                target = self.certificate(ref["step_id"])
                if target is None:
                    raise AdapterError(f"claim on {ref['step_id']}: no certificate for that step in this run yet")
                c["commitment"] = (self.field_commitment(ref["step_id"], ref["path"], target["subject"].get("attempt_id"))
                                   if ref.get("path") else target["outputs"]["commitment"])
            out.append(c)
        return out

    # -- certification of an executed step (no execution here) --
    def _certify(self, step_id: str, inputs, outputs, *, klass: str, method, environment, evidence_type,
                 evidence_detail, claims, attempt, key_c, children) -> dict:
        method = method or (self._declared(step_id) or {}).get("method")
        if not isinstance(method, dict) or "digest" not in method:
            raise AdapterError(f"{step_id}: no method given and the declaration carries none ({{ref, version, digest}})")
        environment = environment or self.environment
        if environment is None:
            raise AdapterError(f"{step_id}: no environment given ({{image_digest, runtime[, model]}})")
        evidence = self._evidence(klass, method, evidence_type, evidence_detail)
        inputs, outputs = plain(inputs), plain(outputs)
        require_json(inputs, f"{step_id} inputs")
        require_json(outputs, f"{step_id} outputs")
        in_c, in_salt = self._intended.pop((step_id, attempt), (None, None))
        if in_c is None:
            in_c, in_salt = salted_commitment(inputs)
        out_c, out_salt = salted_commitment(outputs)
        manifest = self._claims(claims) if claims is not None else None
        try:
            cert = self.auth.issue_step(self.run_id, step_id, klass, method, in_c, out_c, environment, evidence,
                                        flow=self._fl(step_id), trace_id=self.trace_id, task_grant=self.task_grant,
                                        effect=True if key_c is not None else None, idempotency_key=key_c,
                                        attempt=attempt if key_c is not None else None,
                                        claims=manifest, children=children)
        except PolicyError as e:
            self._refused(step_id, e)
            raise
        stem = step_stem(step_id, cert["subject"].get("attempt_id"))
        if f"step-{stem}.dec.json" in self.written:                # a repeated step: keep every certificate
            stem = f"{stem}.{cert['chain']['position']}"
        dump(self.disclose / f"{stem}-inputs.json", {"payload": inputs, "salt": in_salt})
        dump(self.disclose / f"{stem}-outputs.json", {"payload": outputs, "salt": out_salt})
        self._write(cert, self.out / f"step-{stem}.dec.json")
        self.certs.append(cert)
        return cert

    # -- the three boundary calls --
    def step(self, step_id: str, fn: Callable, inputs, *, klass: str, method: Optional[dict] = None,
             environment: Optional[dict] = None, evidence_type: Optional[str] = None,
             evidence_detail: Optional[dict] = None, claims: Optional[list] = None, attempt: int = 1,
             idempotency_key: Optional[str] = None, children: Optional[list] = None):
        """Execute `fn(inputs)` and certify it: disclosure files, the step
        certificate through the gate, the member file. Returns (outputs,
        cert); `outputs` is what the callable returned (a dict or a
        StepResult). A StepFailed is certified with its failure report as
        the output and then re-raised (`cert` attached). `method` defaults
        to the declared step's; `evidence_type` to the class's (ND0
        replay_recipe with the method's registered profile, ND1 hosted
        configuration_record, ND2/ND3 conformance_report). With
        `idempotency_key` the step is an effect step: it must have been
        authorized through this recorder (`authorize` or `effect`)."""
        key_c = self._key(step_id, idempotency_key)
        if key_c is not None:
            rec = self._decisions.get((step_id, attempt))
            if rec is None or rec["decision"]["decision"] != "allow":
                raise AdapterError(f"effect step {step_id} attempt {attempt}: no allow decision chained by this recorder "
                                   "— the callable of an effect step is not executed without one (use effect() or "
                                   "authorize() first)")
        require_json(inputs, f"{step_id} inputs")
        cert_kw = dict(klass=klass, method=method, environment=environment, evidence_type=evidence_type,
                       evidence_detail=evidence_detail, claims=claims, attempt=attempt, key_c=key_c, children=children)
        try:
            outputs = fn(inputs)
        except StepFailed as e:
            self._replayable_failure(step_id, klass, evidence_type, e.outputs if e.outputs_supplied else None)
            e.cert = self._certify(step_id, inputs, e.outputs, **cert_kw)
            raise
        cert = self._certify(step_id, inputs, outputs, **cert_kw)
        return outputs, cert

    @staticmethod
    def _replayable_failure(step_id: str, klass: str, evidence_type, outputs) -> None:
        """Erratum 2026-11-05 (spec/01 "Nondeterminism levels"): a replayable
        step's failure is a replay claim only when the committed output is
        the method's own output for these inputs — `StepFailed(outputs=…)`
        / `Timeout(outputs=…)` supply it, and an effect step records the
        failure on its completion. A failure report in its place would
        verify `disclosed-mismatch`; the adapter refuses to issue it. An
        execution that produced no such output is certified, if at all, as
        an attestation (ND2, with the environment an attestation names)."""
        if klass == "ND0" and evidence_type in (None, "replay_recipe") and outputs is None:
            raise AdapterError(f"{step_id}: an ND0 step failed without an output to commit to; a failure report is not "
                               "replayable. Raise StepFailed(outputs=<the method's output for these inputs>) — the "
                               "failure then rides on the degradation path (or, for an effect step, its completion) — "
                               "or certify the execution as an attestation (ND2)")

    def authorize(self, step_id: str, inputs, policy: Callable[[PolicyRequest], dict], *, attempt: int = 1,
                  approval: Optional[dict] = None, idempotency_key: Optional[str] = None) -> dict:
        """Obtain and chain authorization evidence for an effect step: the
        policy callable is asked once (PolicyRequest) and the fields it
        returns become the policy-decision record, assembled and signed by
        the authority (gates 2f-2h; a cited approval is validated by gate
        2g). `approval` (a human_approval attestation) may also be passed
        here; it is written under approvals/ beside the chain. A `deny` is
        chained as evidence like an `allow`."""
        key_c = self._key(step_id, idempotency_key)
        in_c = self.intend(step_id, inputs, attempt)
        fields = dict(policy(PolicyRequest(self.run_id, step_id, plain(inputs), attempt, idempotency_key,
                                           self._fl(step_id), self.task_grant)) or {})
        if fields.get("decision") not in ("allow", "deny") or not fields.get("policy_version"):
            raise AdapterError(f"{step_id}: the policy callable must return decision allow | deny and policy_version "
                               f"(got {sorted(fields)})")
        approval = approval if approval is not None else fields.get("approval")
        if approval is not None:
            (self.out / "approvals").mkdir(exist_ok=True)
            dump(self.out / "approvals" / f"{cert_digest(approval).split(':', 1)[1]}.json", approval)
        kw = {k: fields[k] for k in ("decision_id", "as_of", "reason", "limits", "expiry") if fields.get(k) is not None}
        try:
            rec = self.auth.authorize_step(self.run_id, step_id, decision=fields["decision"],
                                           policy_version=fields["policy_version"], intended_inputs=in_c,
                                           approval=approval, flow=self._fl(step_id), trace_id=self.trace_id,
                                           idempotency_key=key_c, attempt=attempt, task_grant=self.task_grant, **kw)
        except PolicyError as e:
            self._refused(step_id, e)
            raise
        self._decisions[(step_id, attempt)] = rec
        self._write(rec, unique(self.out / f"authorization-{step_stem(step_id, attempt)}.dec.json", self.written,
                                fields["decision"], str(rec["chain"]["position"])))
        return rec

    def complete(self, step_id: str, status: str, report, *, external_ref=None, attempt: int = 1,
                 idempotency_key: Optional[str] = None) -> dict:
        """Chain completion evidence after an effect step (gate 2i): `report`
        is what the step (or, for `reconciled`, the external system)
        reported, committed and not disclosed; `external_ref`, when given,
        is committed as external_ref_commitment."""
        require_json(report, f"{step_id} completion report")
        out_c, _ = salted_commitment(plain(report))
        ext_c = salted_commitment(plain(external_ref))[0]["commitment"] if external_ref is not None else None
        try:
            member = self.auth.complete_step(self.run_id, step_id, status=status, outputs_commitment=out_c,
                                             external_ref=ext_c, flow=self._fl(step_id), trace_id=self.trace_id,
                                             idempotency_key=self._key(step_id, idempotency_key), attempt=attempt,
                                             task_grant=self.task_grant)
        except PolicyError as e:
            self._refused(step_id, e)
            raise
        self._write(member, unique(self.out / f"completion-{step_stem(step_id, attempt)}.dec.json", self.written,
                                   status, str(member["chain"]["position"])))
        return member

    def effect(self, step_id: str, fn: Callable, inputs, *, policy: Callable[[PolicyRequest], dict],
               idempotency_key: str, attempts_max: int = 1, reconcile: Optional[Callable] = None,
               klass: str, method: Optional[dict] = None, environment: Optional[dict] = None,
               evidence_type: Optional[str] = None, evidence_detail: Optional[dict] = None,
               claims: Optional[list] = None, children: Optional[list] = None) -> EffectResult:
        """The effect-step triple, per attempt: authorization (the policy
        callable) -> the step -> completion. The callable's outcome is the
        completion status: it returned -> `completed`; raised StepFailed ->
        `failed`; raised Timeout (or TimeoutError) -> `unknown`, after which
        `reconcile(idempotency_key)` — returning `completed | failed |
        unknown`, optionally as (status, report[, external_ref]) — is asked
        once and a `reconciled` completion is chained when it answered. A
        failed attempt is retried up to `attempts_max` under the same key
        (the authority refuses a retry that binding B17 forbids). After a
        `deny` the callable is not executed (the adapter's one runtime
        rule; ADR-0005)."""
        key_c = self._key(step_id, idempotency_key)
        result = EffectResult(step_id, key_c)
        cert_kw = dict(klass=klass, method=method, environment=environment, evidence_type=evidence_type,
                       evidence_detail=evidence_detail, claims=claims, key_c=key_c, children=children)
        attempt = 1
        while True:
            rec = self.authorize(step_id, inputs, policy, attempt=attempt, idempotency_key=idempotency_key)
            a = Attempt(attempt, rec, rec["decision"]["decision"])
            result.attempts.append(a)
            if a.decision != "allow":
                return result                                   # denied: nothing is executed, nothing more is chained
            external_ref = None
            try:
                outputs = fn(inputs)
                status, report = "completed", plain(outputs)
                external_ref = getattr(outputs, "external_ref", None)
            except StepFailed as e:
                outputs, status, report = e.outputs, "failed", e.report
                self._replayable_failure(step_id, klass, evidence_type, outputs if e.outputs_supplied else None)
            except (Timeout, TimeoutError) as e:
                report = getattr(e, "report", None) or {"error": str(e) or "timeout"}
                outputs = getattr(e, "outputs", None)
                self._replayable_failure(step_id, klass, evidence_type, outputs)
                outputs, status = (outputs if outputs is not None else report), "unknown"
            a.outputs = outputs
            a.certificate = self._certify(step_id, inputs, outputs, attempt=attempt, **cert_kw)
            a.completion = self.complete(step_id, status, report, external_ref=external_ref, attempt=attempt,
                                         idempotency_key=idempotency_key)
            a.status = status
            if status == "unknown" and reconcile is not None:
                answer = reconcile(idempotency_key)
                r_status, r_report, r_ext = (answer, {}, None) if isinstance(answer, str) else (tuple(answer) + (None, None))[:3]
                if r_status in ("completed", "failed"):
                    a.reconciled = self.complete(step_id, "reconciled", {"status": r_status, **(r_report or {})},
                                                 external_ref=r_ext, attempt=attempt, idempotency_key=idempotency_key)
                    a.status = r_status
            if a.status == "failed" and attempt < attempts_max:
                attempt += 1
                continue
            return result

    def close(self, *, outcome: Optional[str] = None, termination: Optional[str] = "completed",
              via: Optional[dict] = None, completion_none: Optional[dict] = None, bundle: bool = True) -> dict:
        """Close the run: the run certificate through the gate (outcome
        checked against the declared outcomes; `terminated_at` from the
        clock beside `termination`; `via` per step; `completion_none`
        {step_id: reason} for an effect step closed without completion).
        Writes run.dec.json and, unless `bundle` is False, trust-bundle.json
        beside it so `dec-verify --dir` resolves every key class."""
        closure = {"outcome": outcome, "termination": termination, "via": via, "completion_none": completion_none}
        if termination is not None:
            closure["terminated_at"] = self.clock()
        try:
            run = self.auth.issue_run(self.run_id, self.agent_version, **{k: v for k, v in closure.items() if v is not None})
        except PolicyError as e:
            self._refused("run", e)
            raise
        dump(self.out / "run.dec.json", run)
        if bundle:
            dump(self.out / "trust-bundle.json", self.auth.store.trust_bundle())
        self.run = run
        return run
