#!/usr/bin/env python3
"""A minimal declared-flow runner over the DEC runtime adapter (S4 unit R2;
ADR-0002). It executes a `flow.spec/v0.2` descriptor over Python callables
— one per declared step — and records every step through a `Recorder`, so
the run directory it leaves behind verifies with `dec-verify` and its
manifest reads against the declaration it executed. It is the smallest
thing that is "a real runtime" for the paper's adoption claim and the
reference a compiled runtime (S5) is measured against. It is not an agent
framework: no planner, no tool loop, no model — those are the callables'
business.

What it honours from the declaration: `next` (with the linear default),
`kind: choice | loop` (the callable names the successor with
`StepResult(to=...)`), `on_fail {to | outcome, latch}`, a loop's `bound
{max, on_exceed}` in all four forms (`fail`, `flag`, `{to}`, `{outcome}`),
`effect: true` with `attempts {max, on_exceed}` (through
`Recorder.effect`, so the policy callable decides and the evidence triple
is chained), and the declared `outcomes`. It closes the run with
`outcome`, `termination`, `terminated_at` and the realized `via` map.

The run state is one JSON object: it starts as the trigger inputs; each
step's callable receives the state (its certified inputs) and what it
returns — outputs, or a failure report — is merged into the state for the
next step. The state the callable receives is the step's committed data
boundary, nothing less: selective disclosure is per field at the step.

Runtime rules the runner adds, each a refusal that closes the run
`termination: failed` with a note, never a silent fix-up: a step may only
take a declared edge; a step is not re-entered off every declared path
from a latched edge's target (the verifier would read the re-entry as
divergent); a step repeats only on a declared loop step's cycle (so a run
is bounded); a loop step does not begin iteration `bound.max + 1` unless
`on_exceed` is `flag`. Everything else is the authority's gate: the runner
refuses nothing the gate would allow and allows nothing it refuses.

What the runner does not do: it does not make a step correct, a decision
right or a degradation wise; it records that the declared path was taken,
and which edge each step arrived by (paper §6.4).
"""
import copy
import pathlib
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from dec_authority import declared_outcomes  # noqa: E402
from runtime import AdapterError, Cancelled, Recorder, StepFailed, StepResult, plain, require_json  # noqa: E402

__all__ = ["FlowRunner", "StepImpl", "RunResult", "StepResult", "StepFailed", "Cancelled"]
from verify_dec import _dag as declared_dag, flow_steps  # noqa: E402

try:
    import yaml
except ImportError:  # pragma: no cover - pyyaml is a declared dependency
    yaml = None


@dataclass
class StepImpl:
    """The implementation of one declared step: `fn(inputs) -> outputs |
    StepResult`, plus what its certificate must carry — `klass` as the
    component asserts it, `method` ({ref, version, digest[, kind]};
    default: the declared step's), `environment` ({image_digest, runtime[,
    model]}; default: the recorder's), `evidence_type` / `evidence_detail`
    (default per class), `claims` (a claims manifest; entries without a
    commitment take it from the chain). An effect step needs `policy` (the
    policy callable) and may name its `idempotency_key` (a string or a
    callable of the state; default: a key per visit of the step) and a
    `reconcile(key)` callable for `unknown` completions."""
    fn: Callable[[dict], Any]
    klass: str
    method: Optional[dict] = None
    environment: Optional[dict] = None
    evidence_type: Optional[str] = None
    evidence_detail: Optional[dict] = None
    claims: Optional[list] = None
    policy: Optional[Callable] = None
    reconcile: Optional[Callable] = None
    idempotency_key: Any = None

    def __call__(self, inputs):
        return self.fn(inputs)

    def certification(self) -> dict:
        return dict(klass=self.klass, method=self.method, environment=self.environment,
                    evidence_type=self.evidence_type, evidence_detail=self.evidence_detail, claims=self.claims)


@dataclass
class RunResult:
    """What a run left behind: the manifest fields the run closed with, the
    realized path (one entry per visit of a step; attempts of an effect
    step are one visit), the step certificates and the run certificate,
    the `via` map as passed at closure, the runner's notes (degradation
    edges taken, exceedances, refusals, denials — the runtime's own account,
    not evidence) and the recorder (its directory holds the files)."""
    outcome: Optional[str]
    termination: str
    path: list
    certificates: list
    run: dict
    via: dict
    notes: list = field(default_factory=list)
    recorder: Optional[Recorder] = None


class FlowRunner:
    """`FlowRunner(descriptor, steps, recorder_factory).run(trigger_inputs)`.
    `descriptor`: a flow.spec/v0.2 document (dict) or the path of its
    `.flow.yaml`; `steps`: `{step_id: StepImpl}`; `recorder_factory(flow=,
    trace_id=) -> Recorder` (the seam a hosted runtime supplies: which
    authority, which directory, which grant). `default_outcome` ends a run
    whose terminal step names none."""

    def __init__(self, descriptor, steps: dict, recorder_factory: Callable[..., Recorder], *,
                 default_outcome: Optional[str] = None):
        if not isinstance(descriptor, dict):
            if yaml is None:
                raise SystemExit("pyyaml is required to read a flow descriptor")
            descriptor = yaml.safe_load(pathlib.Path(descriptor).read_text())
        self.doc = descriptor
        meta = self.doc.get("metadata") or {}
        self.flow = {"id": meta.get("id"), "version": str(meta.get("version"))}
        self.steps = dict(steps)
        self.recorder_factory = recorder_factory
        self.default_outcome = default_outcome
        self.ids, self.kinds, self.adj, self.forward, self.back, self.reach, self.by_id = declared_dag(self.doc)
        if not self.ids:
            raise AdapterError(f"flow {self.flow['id']}@{self.flow['version']} declares no steps")
        self.primary = {}
        for i, s in enumerate(flow_steps(self.doc)):
            nxt = s.get("next") or ([self.ids[i + 1]] if i + 1 < len(self.ids) else [])
            self.primary[s.get("id")] = [n for n in nxt if n in self.kinds]
        self.loop_steps = [s for s in self.ids if self.kinds[s] == "loop" and s in self.reach[s]]
        self.outcomes = declared_outcomes(self.doc)

    # -- declaration helpers --
    def _may_repeat(self, s: str) -> bool:
        return any(s == L or (L in self.reach[s] and s in self.reach[L]) for L in self.loop_steps)

    def _error_outcome(self) -> Optional[str]:
        """`fail` and an undeclared failure end the run in `error` when the
        flow declares that outcome (the default set does); else no outcome."""
        return "error" if "error" in self.outcomes else None

    def _target(self, sid: str, field_name: str, target, latches: list, notes: list) -> tuple:
        """A declared degradation target -> the next action: ("step", id,
        "on_fail") for {to}, ("end", outcome, "completed") for {outcome} and
        `fail` (which is {outcome: error} with termination failed)."""
        if isinstance(target, dict) and target.get("to"):
            to = target["to"]
            if to not in self.kinds:
                raise AdapterError(f"{sid}: {field_name}.to names an undeclared step {to!r}")
            if target.get("latch"):
                latches.append((sid, to))
            notes.append(f"{sid} -> {to} ({field_name}{', latched' if target.get('latch') else ''})")
            return ("step", to, "on_fail")
        if isinstance(target, dict) and target.get("outcome"):
            notes.append(f"{sid} -> outcome {target['outcome']} ({field_name})")
            return ("end", target["outcome"], "completed")
        if target == "fail":
            notes.append(f"{sid} -> outcome error ({field_name}: fail)")
            return ("end", self._error_outcome(), "failed")
        notes.append(f"{sid}: failed with no {field_name} declared; the run fails")
        return ("end", self._error_outcome(), "failed")

    def _degrade(self, sid: str, field_name: str, latches: list, notes: list) -> tuple:
        decl = self.by_id[sid]
        if field_name == "attempts.on_exceed":
            target = (decl.get("attempts") or {}).get("on_exceed") if isinstance(decl.get("attempts"), dict) else None
        else:
            target = decl.get("on_fail")
        return self._target(sid, field_name, target, latches, notes)

    def _advance(self, sid: str, outputs, counts: dict, latches: list, notes: list) -> tuple:
        """The next action after `sid` completed on the primary path."""
        decl = self.by_id[sid]
        successors = self.primary[sid]
        to, outcome = getattr(outputs, "to", None), getattr(outputs, "outcome", None)
        if not successors:
            if to is not None:
                notes.append(f"refused: {sid} is a terminal step and named successor {to!r}")
                return ("end", self._error_outcome(), "failed")
            return ("end", outcome or self.default_outcome, "completed")
        if outcome is not None:
            raise AdapterError(f"{sid}: only a terminal step ends the run with an outcome; a step ends a run early "
                               "through its declared on_fail {outcome} edge (raise StepFailed)")
        if to is None:
            if len(successors) != 1:
                raise AdapterError(f"{sid} declares successors {successors}; its callable must return StepResult(to=...)")
            to = successors[0]
        if to not in successors:
            notes.append(f"refused: {sid} -> {to} is not a declared edge (next: {successors})")
            return ("end", self._error_outcome(), "failed")
        if self.kinds[sid] == "loop" and sid in self.reach.get(to, set()):     # the branch begins another iteration
            bound = decl.get("bound") if isinstance(decl.get("bound"), dict) else {}
            mx, on_exceed = bound.get("max"), bound.get("on_exceed", "flag")
            if isinstance(mx, int) and counts[sid] >= mx:
                if on_exceed == "flag":
                    notes.append(f"loop-exceeded: {sid} begins iteration {counts[sid] + 1} > bound.max {mx} "
                                 "(on_exceed: flag; the run continues)")
                    return ("step", to, "primary")
                notes.append(f"loop-exceeded: {sid} would begin iteration {counts[sid] + 1} > bound.max {mx}")
                return self._target(sid, "bound.on_exceed", on_exceed, latches, notes)
        return ("step", to, "primary")

    def _refusal(self, sid: str, counts: dict, latches: list) -> Optional[str]:
        for src, tgt in latches:
            if sid != tgt and sid not in self.reach.get(tgt, set()):
                return (f"refused: latched re-entry — {sid} is off every declared path from {tgt} after the latched "
                        f"edge {src} -> {tgt} was taken")
        if counts.get(sid, 0) >= 1 and not self._may_repeat(sid):
            return f"refused: repeat — {sid} ran already and is not on a declared loop step's cycle"
        return None

    def _key(self, impl: StepImpl, rec: Recorder, sid: str, state: dict, visit: int) -> str:
        if callable(impl.idempotency_key):
            return str(impl.idempotency_key(state))
        if impl.idempotency_key is not None:
            return str(impl.idempotency_key)
        return f"{self.flow['id']}@{self.flow['version']}:{rec.run_id}:{sid}:{visit}"

    # -- the run --
    def run(self, trigger_inputs, *, trace_id: Optional[str] = None) -> RunResult:
        rec = self.recorder_factory(flow=self.flow, trace_id=trace_id)
        state = plain(trigger_inputs)
        require_json(state, "trigger inputs")
        path, via, notes, counts, latches = [], {}, [], {}, []
        pending = ("step", self.ids[0], "primary")
        outcome, termination = None, "completed"
        sid, n_before = None, 0
        try:
            while pending[0] == "step":
                _, sid, how = pending
                refusal = self._refusal(sid, counts, latches)
                if refusal:
                    notes.append(refusal)
                    pending = ("end", self._error_outcome(), "failed")
                    break
                decl = self.by_id[sid]
                impl = self.steps.get(sid)
                if impl is None:
                    raise AdapterError(f"no implementation for declared step {sid}")
                if self.kinds[sid] == "fanout":
                    raise AdapterError(f"{sid} is a fanout step; FlowRunner executes sequential flows only")
                counts[sid] = counts.get(sid, 0) + 1
                inputs = copy.deepcopy(state)
                n_before = len(rec.certs)
                path.append(sid)
                if decl.get("effect") is True or impl.policy is not None:
                    if impl.policy is None:
                        raise AdapterError(f"{sid} is declared an effect step; its StepImpl needs a policy callable")
                    attempts = decl.get("attempts") if isinstance(decl.get("attempts"), dict) else {}
                    res = rec.effect(sid, impl.fn, inputs, policy=impl.policy,
                                     idempotency_key=self._key(impl, rec, sid, state, counts[sid]),
                                     attempts_max=attempts.get("max", 1), reconcile=impl.reconcile,
                                     **impl.certification())
                    if res.outputs is not None:
                        state.update(plain(res.outputs))
                    if res.status == "completed":
                        pending = self._advance(sid, res.outputs, counts, latches, notes)
                    elif res.status == "denied":
                        rsn = res.attempts[-1].authorization["decision"].get("reason")
                        notes.append(f"{sid}: denied" + (f" ({rsn})" if rsn else "") + "; the callable was not executed")
                        pending = self._degrade(sid, "on_fail", latches, notes)
                    elif res.status == "failed" and attempts and len(res.attempts) >= attempts.get("max", 1):
                        notes.append(f"attempts-exceeded: {sid} failed {len(res.attempts)} attempt(s) = attempts.max")
                        pending = self._degrade(sid, "attempts.on_exceed", latches, notes)
                    else:                                             # failed within attempts, or unknown (no retry: B17)
                        notes.append(f"{sid}: completion {res.status}")
                        pending = self._degrade(sid, "on_fail", latches, notes)
                else:
                    try:
                        outputs, _ = rec.step(sid, impl.fn, inputs, **impl.certification())
                    except StepFailed as e:
                        state.update(plain(e.outputs))
                        notes.append(f"{sid}: failed ({e.message})")
                        pending = self._degrade(sid, "on_fail", latches, notes)
                    else:
                        state.update(plain(outputs))
                        pending = self._advance(sid, outputs, counts, latches, notes)
                for _ in rec.certs[n_before:]:                         # one via entry per certificate issued on this visit
                    via.setdefault(sid, []).append(how)
        except Cancelled as e:
            termination, outcome = "cancelled", None
            notes.append(f"cancelled at {sid}" + (f" ({e})" if str(e) else ""))
            if path and path[-1] == sid and len(rec.certs) == n_before:
                path.pop()                                             # the interrupted step issued no certificate
        except Exception:                                              # a defect in a callable or a gate refusal: close, then surface
            if rec.members:                                            # anything chained closes (an empty manifest is a run, erratum 2026-11-05)
                rec.close(outcome=self._error_outcome(), termination="failed", via=self._via(via))
            raise
        else:
            if pending[0] == "end":
                _, outcome, termination = pending
        run = rec.close(outcome=outcome, termination=termination, via=self._via(via))
        return RunResult(outcome, termination, path, list(rec.certs), run, self._via(via), notes, rec)

    @staticmethod
    def _via(via: dict) -> dict:
        """Every step that issued a certificate gets an explicit entry: a
        string when every occurrence arrived the same way, else one value
        per occurrence in chain order."""
        return {s: (v[0] if len(set(v)) == 1 else list(v)) for s, v in via.items()}

