# vendored from azimuth-ink/polydiagram@e768f1c — canonical copy lives there (tools/validate_diagram.py); do not edit here.
# docs/diagrams/SOURCE records the sha256 of everything below this two-line header; tools/check_topology.py verifies it.
#!/usr/bin/env python3
"""Polydiagram — diagram validator (Topology / Layer / View / Interaction).

Beyond envelope schema validation (diagram.spec/v0.2; v0.1 documents remain
valid), enforces:

  DG1  path hygiene: all refs repo-root-relative, no '..', no absolute, exist
  DG2  Topology: unique node/edge ids; edge from/to resolve
  DG3  Layer: annotation refs resolve to base node/edge ids; unique refs per
       section; network mtls requires certificate
  DG4  Layer: network EDGE annotations must declare protocol
  DG5  imports: fragment file+key exist; fragments are single-level (no $use
       inside a fragment); unknown $use names rejected
  DG6  merged annotation data (defaults < fragment < local, $use removed)
       validates against the domain profile (network/authn/authz built in;
       x-* via metadata.annotation_schema)
  DG7  domain 'flow' is reserved (derived projection) — authored flow layers
       rejected
  DG8  View: every layer loads, is a Layer, and shares the view's base;
       display.isolate and badge prefixes name layers in the view, or the
       derived 'flow' layer (flow:<flow-id>:<step-id>:<field> selectors,
       resolved against --flows-dir when given)
  DG9  (--flows-dir) every flow step component exists as a topology node
       component — the closed-loop check (binding B1)
  DG10 (--flows-dir) every flow step with nd_class ND0|ND1 carries a
       well-formed method.digest (binding B5 at the diagram gate)
  DG11 Interaction: base is a Topology; every participants[].node is a base
       node id; participant ids unique; every messages[].from/to is a
       participant id; seq strictly increasing; if `flow` is set (requires
       --flows-dir): the flow id@version resolves, every flow_step is a step
       of it, and a message nd_class equals the bound step's declared nd_class
  DG12 (--flows-dir) every flow step carrying slo / required_telemetry /
       debug_scenarios validates against the flow schema's answerability
       definitions — reported under the diagram gate
  DG13 (2026-10-11) Interaction: messages[].via, when present, is primary
       or on_fail (also enforced by schema); if `flow` is set (requires
       --flows-dir), every message with via on_fail and a flow_step names a
       step that is the `to` target of at least one declared on_fail edge
       of that flow — otherwise a finding naming the message's seq and
       flow_step. Absent via is read as primary and is not checked; via
       on_fail without flow_step is permitted and unchecked.

Referenced documents are fully validated transitively (memoized).
Exit 0 = valid; 1 = findings; 2 = usage/load error.
"""
import argparse
import copy
import fnmatch
import json
import pathlib
import re
import sys

try:
    import yaml
    from jsonschema import Draft202012Validator
except ImportError as e:  # pragma: no cover
    print(f"missing dependency: {e.name} (pip install -r requirements-dev.txt)", file=sys.stderr)
    sys.exit(2)

TOOLS = pathlib.Path(__file__).resolve().parent

def _schema_path(name: str) -> pathlib.Path:
    """Resolve a schema in both layouts: installed package (schemas/ beside
    this module) and repo checkout (tools/../spec/schemas/)."""
    for cand in (TOOLS / "schemas" / name, TOOLS.parent / "spec" / "schemas" / name):
        if cand.exists():
            return cand
    raise SystemExit(f"schema not found: {name} (looked in package and repo layouts)")

SCHEMA = json.loads(_schema_path("diagram.schema.json").read_text())
DOMAIN_PROFILES = {
    name: {"$defs": SCHEMA["$defs"], "$ref": f"#/$defs/domain_{name}_annotation"}
    for name in ("network", "authn", "authz")
}
# Flow schema (flow.spec/v0.2): DG12 validates answerability blocks against
# its $defs; DG10 shares the flow validator's digest rule.
FLOW_SCHEMA = json.loads(_schema_path("flow.schema.json").read_text())
ANSWERABILITY_DEFS = {
    "slo": "stepSlo",
    "required_telemetry": "requiredTelemetry",
    "debug_scenarios": None,  # array of debugScenario
}
FLOW_BADGE_FIELDS = ("answerability", "completeness", "nd_class", "slo", "criticality")
REPLAYABLE_ND_CLASSES = ("ND0", "ND1")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class Ctx:
    def __init__(self, root):
        self.root = pathlib.Path(root).resolve()
        self.findings = []
        self.cache = {}          # repo-path -> (kind, doc) for validated docs
        self.envelope = Draft202012Validator(SCHEMA)
        self.flows = None        # None until --flows-dir is loaded: list of (path, doc)
        self.flow_index = {}     # (id, version) -> [(path, doc)]
        self.flows_by_id = {}    # id -> [(path, doc)]

    def fail(self, where, msg):
        self.findings.append(f"{where}: {msg}")


def safe_path(ctx, ref, where):
    if ref.startswith("/") or ".." in ref.split("/"):
        ctx.fail(where, f"DG1: illegal path '{ref}' (must be repo-root-relative, no '..')")
        return None
    p = (ctx.root / ref).resolve()
    if not str(p).startswith(str(ctx.root)):
        ctx.fail(where, f"DG1: path escapes repo root: '{ref}'")
        return None
    if not p.exists():
        ctx.fail(where, f"DG1: referenced file does not exist: '{ref}'")
        return None
    return p


def load_doc(ctx, ref, where):
    """Load, envelope-validate, and structurally validate a document (memoized)."""
    if ref in ctx.cache:
        return ctx.cache[ref]
    p = safe_path(ctx, ref, where)
    if p is None:
        return None
    try:
        doc = yaml.safe_load(p.read_text())
    except Exception as e:
        ctx.fail(ref, f"load error: {e}")
        return None
    errs = sorted(ctx.envelope.iter_errors(doc), key=lambda e: e.json_path)
    if errs:
        for e in errs[:5]:
            ctx.fail(ref, f"schema: {e.json_path}: {e.message[:110]}")
        ctx.cache[ref] = None
        return None
    kind = doc.get("kind")
    ctx.cache[ref] = (kind, doc)  # pre-cache to break accidental cycles
    if kind == "Topology":
        check_topology(ctx, ref, doc)
    elif kind == "Layer":
        check_layer(ctx, ref, doc)
    elif kind == "View":
        check_view(ctx, ref, doc)
    elif kind == "Interaction":
        check_interaction(ctx, ref, doc)
    return ctx.cache[ref]


def check_topology(ctx, ref, doc):
    node_ids = [n["id"] for n in doc["nodes"]]
    edge_ids = [e["id"] for e in doc.get("edges", [])]
    for dup in {i for i in node_ids if node_ids.count(i) > 1}:
        ctx.fail(ref, f"DG2: duplicate node id '{dup}'")
    for dup in {i for i in edge_ids if edge_ids.count(i) > 1}:
        ctx.fail(ref, f"DG2: duplicate edge id '{dup}'")
    ns = set(node_ids)
    for e in doc.get("edges", []):
        for end in ("from", "to"):
            if e[end] not in ns:
                ctx.fail(ref, f"DG2: edge '{e['id']}' {end} '{e[end]}' is not a node")


def resolve_fragment(ctx, ref, imports, name, where):
    if name not in imports:
        ctx.fail(where, f"DG5: unknown $use '{name}'")
        return {}
    spec = imports[name]
    p = safe_path(ctx, spec["path"], where)
    if p is None:
        return {}
    try:
        frag_doc = yaml.safe_load(p.read_text()) or {}
    except Exception as e:
        ctx.fail(where, f"DG5: fragment load error: {e}")
        return {}
    frag = frag_doc.get(spec["fragment"])
    if frag is None:
        ctx.fail(where, f"DG5: fragment key '{spec['fragment']}' not in {spec['path']}")
        return {}
    if "$use" in json.dumps(frag):
        ctx.fail(where, f"DG5: fragment '{name}' is not single-level (contains $use)")
        return {}
    return copy.deepcopy(frag)


def shallow_merge(base, over):
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = shallow_merge(out[k], v)   # objects merge recursively; scalars/arrays replace
        else:
            out[k] = copy.deepcopy(v)
    return out


def check_layer(ctx, ref, doc):
    meta = doc["metadata"]
    if meta["domain"] == "flow":
        ctx.fail(ref, "DG7: domain 'flow' is reserved for the derived flow projection")
    base = load_doc(ctx, doc["base"], ref)
    if base is None or base[0] != "Topology":
        if base is not None:
            ctx.fail(ref, f"DG3: base '{doc['base']}' is kind {base[0]}, expected Topology")
        return
    topo = base[1]
    node_ids = {n["id"] for n in topo["nodes"]}
    edge_ids = {e["id"] for e in topo.get("edges", [])}

    profile = DOMAIN_PROFILES.get(meta["domain"])
    if profile is None and meta["domain"].startswith("x-"):
        aspath = meta.get("annotation_schema")
        if not aspath:
            ctx.fail(ref, f"DG6: x- domain '{meta['domain']}' requires metadata.annotation_schema")
        else:
            p = safe_path(ctx, aspath, ref)
            if p is not None:
                profile = json.loads(p.read_text())
    pval = Draft202012Validator(profile) if profile else None
    imports = doc.get("imports", {})
    defaults = doc.get("defaults", {})

    for section, idset in (("node_annotations", node_ids), ("edge_annotations", edge_ids)):
        seen = set()
        for ann in doc.get(section, []):
            where = f"{ref}[{section}:{ann['ref']}]"
            if ann["ref"] in seen:
                ctx.fail(where, "DG3: duplicate annotation ref in section")
            seen.add(ann["ref"])
            if ann["ref"] not in idset:
                ctx.fail(where, f"DG3: '{ann['ref']}' not in base {section.split('_')[0]} ids")
            data = copy.deepcopy(ann["data"])
            use = data.pop("$use", None)
            merged = defaults
            if use is not None:
                merged = shallow_merge(merged, resolve_fragment(ctx, ref, imports, use, where))
            merged = shallow_merge(merged, data)
            if pval is not None:
                for e in sorted(pval.iter_errors(merged), key=lambda e: e.json_path):
                    ctx.fail(where, f"DG6: {e.json_path}: {e.message[:110]}")
            if meta["domain"] == "network":
                tls = merged.get("tls") or {}
                if tls.get("mode") == "mtls" and "certificate" not in tls:
                    ctx.fail(where, "DG3: tls.mode=mtls requires tls.certificate")
                if section == "edge_annotations" and "protocol" not in merged:
                    ctx.fail(where, "DG4: network edge annotation must declare protocol")


def _flow_steps(doc):
    return [s for s in ((doc.get("spec") or {}).get("steps") or []) if isinstance(s, dict)]


def _on_fail_targets(steps):
    """Step ids that are the `to` target of at least one declared
    degradation edge of the flow (DG13): a per-step on_fail, or the
    object form of a loop's bound.on_exceed or an effect step's
    attempts.on_exceed (erratum 2026-10-25, DECISION-S1; spec/02)."""
    out = set()
    for s in steps:
        for holder, key in ((s, "on_fail"), (s.get("bound"), "on_exceed"), (s.get("attempts"), "on_exceed")):
            if isinstance(holder, dict):
                edge = holder.get(key)
                if isinstance(edge, dict) and isinstance(edge.get("to"), str):
                    out.add(edge["to"])
    return out


def check_view(ctx, ref, doc):
    base = load_doc(ctx, doc["base"], ref)
    layer_ids = set()
    for lref in doc["layers"]:
        layer = load_doc(ctx, lref, ref)
        if layer is None:
            continue
        if layer[0] != "Layer":
            ctx.fail(ref, f"DG8: '{lref}' is kind {layer[0]}, expected Layer")
            continue
        layer_ids.add(layer[1]["metadata"]["id"])
        if layer[1]["base"] != doc["base"]:
            ctx.fail(ref, f"DG8: layer '{lref}' base '{layer[1]['base']}' != view base '{doc['base']}'")
    disp = doc.get("display", {})
    iso = disp.get("isolate")
    if iso and iso != "flow" and iso not in layer_ids:
        ctx.fail(ref, f"DG8: display.isolate '{iso}' is not a layer in this view")
    for badge in (disp.get("edge_badges", []) + disp.get("node_badges", [])):
        lid = badge.split(":", 1)[0]
        if lid == "flow":
            # derived flow layer: flow:<flow-id>:<step-id>:<field>
            parts = badge.split(":")
            if len(parts) != 4 or parts[3] not in FLOW_BADGE_FIELDS:
                ctx.fail(ref, f"DG8: flow badge '{badge}' must be flow:<flow-id>:<step-id>:<field> "
                              f"with field in {{{', '.join(FLOW_BADGE_FIELDS)}}}")
            elif ctx.flows is not None:
                _, fid, sid, _ = parts
                flows = ctx.flows_by_id.get(fid)
                if not flows:
                    ctx.fail(ref, f"DG8: flow badge '{badge}' references unknown flow '{fid}' (not in --flows-dir)")
                elif not any(s.get("id") == sid for _, fdoc in flows for s in _flow_steps(fdoc)):
                    ctx.fail(ref, f"DG8: flow badge '{badge}' references unknown step '{sid}' of flow '{fid}'")
            continue
        if lid not in layer_ids:
            ctx.fail(ref, f"DG8: badge '{badge}' references unknown layer '{lid}'")
    _ = base  # base fully validated via load_doc


def check_interaction(ctx, ref, doc):
    base = load_doc(ctx, doc["base"], ref)
    if base is None:
        return
    if base[0] != "Topology":
        ctx.fail(ref, f"DG11: base '{doc['base']}' is kind {base[0]}, expected Topology")
        return
    node_ids = {n["id"] for n in base[1]["nodes"]}
    pids = []
    for p in doc["participants"]:
        if p["id"] in pids:
            ctx.fail(ref, f"DG11: duplicate participant id '{p['id']}'")
        pids.append(p["id"])
        if p["node"] not in node_ids:
            ctx.fail(ref, f"DG11: participant '{p['id']}' node '{p['node']}' is not a node of {doc['base']}")
    pset = set(pids)

    flow_ref = doc.get("flow")
    steps = None
    degradation_targets = set()
    if flow_ref is not None:
        key = (flow_ref["id"], flow_ref["version"])
        label = f"{key[0]}@{key[1]}"
        if ctx.flows is None:
            print(f"note: {ref} binds flow {label}; pass --flows-dir to check flow_step/nd_class bindings (DG11) and via (DG13)",
                  file=sys.stderr)
        else:
            matches = ctx.flow_index.get(key, [])
            if not matches:
                ctx.fail(ref, f"DG11: flow '{label}' not found in --flows-dir")
            elif len(matches) > 1:
                ctx.fail(ref, f"DG11: flow '{label}' is declared in more than one file: "
                              + ", ".join(str(m[0]) for m in matches))
            else:
                steps = {s.get("id"): s for s in _flow_steps(matches[0][1])}
                degradation_targets = _on_fail_targets(steps.values())

    last_seq = None
    for i, m in enumerate(doc["messages"]):
        where = f"{ref}[messages:{i}]"
        if last_seq is not None and m["seq"] <= last_seq:
            ctx.fail(where, f"DG11: seq {m['seq']} is not greater than the previous seq {last_seq}")
        last_seq = m["seq"]
        for end in ("from", "to"):
            if m[end] not in pset:
                ctx.fail(where, f"DG11: {end} '{m[end]}' is not a participant")
        fs = m.get("flow_step")
        if fs is not None and flow_ref is None:
            ctx.fail(where, f"DG11: flow_step '{fs}' given but the document binds no flow")
        if "nd_class" in m and fs is None:
            # the class is "as declared" on a step; with no bound step there is no declaration
            ctx.fail(where, f"DG11: message nd_class '{m['nd_class']}' but no flow_step to declare it")
        if steps is not None and fs is not None:
            step = steps.get(fs)
            if step is None:
                ctx.fail(where, f"DG11: flow_step '{fs}' is not a step of flow '{flow_ref['id']}@{flow_ref['version']}'")
            else:
                if "nd_class" in m:
                    declared = step.get("nd_class")
                    if declared is None:
                        ctx.fail(where, f"DG11: message nd_class '{m['nd_class']}' but step '{fs}' declares no nd_class")
                    elif declared != m["nd_class"]:
                        ctx.fail(where, f"DG11: message nd_class '{m['nd_class']}' != step '{fs}' declared nd_class '{declared}'")
                # DG13 — a message that says it realizes a degradation edge names a
                # step the flow declares as a degradation target (absent via = primary,
                # unchecked; via on_fail without flow_step is permitted and unchecked)
                if m.get("via") == "on_fail" and fs not in degradation_targets:
                    ctx.fail(where, f"DG13: message seq {m['seq']} via on_fail: flow_step '{fs}' is not the to target of "
                                    f"any declared on_fail edge of flow '{flow_ref['id']}@{flow_ref['version']}'")


def load_flows(ctx, flows_dir, excludes=()):
    """Every *.flow.yaml under flows_dir (minus --exclude globs matched against
    the path relative to flows_dir), indexed by (id, version) and by id."""
    root = pathlib.Path(flows_dir)
    ctx.flows = []
    for fp in sorted(root.rglob("*.flow.yaml")):
        rel = fp.relative_to(root).as_posix()
        if any(fnmatch.fnmatch(rel, pat) for pat in excludes):
            continue
        try:
            fdoc = yaml.safe_load(fp.read_text())
        except Exception as e:
            ctx.fail(str(fp), f"load error: {e}")
            continue
        if not isinstance(fdoc, dict):
            continue
        ctx.flows.append((fp, fdoc))
        meta = fdoc.get("metadata") or {}
        fid, ver = meta.get("id"), meta.get("version")
        if fid:
            ctx.flows_by_id.setdefault(fid, []).append((fp, fdoc))
            ctx.flow_index.setdefault((fid, str(ver)), []).append((fp, fdoc))


def cross_check_flows(ctx):
    """DG9: every flow step component appears as some validated topology node
    component. DG10: ND0/ND1 steps carry a well-formed method.digest.
    DG12: answerability blocks validate against the flow schema's $defs."""
    topo_components = set()
    for _, entry in ctx.cache.items():
        if entry and entry[0] == "Topology":
            topo_components |= {n["component"] for n in entry[1]["nodes"]}
    defs = {"$defs": FLOW_SCHEMA["$defs"]}
    block_validators = {
        "slo": Draft202012Validator({**defs, "$ref": "#/$defs/stepSlo"}),
        "required_telemetry": Draft202012Validator({**defs, "$ref": "#/$defs/requiredTelemetry"}),
        "debug_scenarios": Draft202012Validator({**defs, "type": "array", "minItems": 1,
                                                 "items": {"$ref": "#/$defs/debugScenario"}}),
    }
    for fp, fdoc in ctx.flows:
        fid = (fdoc.get("metadata") or {}).get("id")
        for step in _flow_steps(fdoc):
            sid = step.get("id")
            comp = step.get("component")
            if topo_components and comp and comp not in topo_components:
                ctx.fail(str(fp), f"DG9: flow step '{sid}' component '{comp}' has no topology node")
            nd = step.get("nd_class")
            if nd in REPLAYABLE_ND_CLASSES:
                method = step.get("method") if isinstance(step.get("method"), dict) else {}
                digest = method.get("digest")
                if not digest:
                    ctx.fail(str(fp), f"DG10: flow '{fid}' step '{sid}' declares nd_class {nd} without method.digest")
                elif not DIGEST_RE.match(str(digest)):
                    ctx.fail(str(fp), f"DG10: flow '{fid}' step '{sid}' method.digest '{digest}' is not sha256:<64 hex>")
            for block, bval in block_validators.items():
                if block in step:
                    for e in sorted(bval.iter_errors(step[block]), key=lambda e: e.json_path):
                        ctx.fail(str(fp), f"DG12: flow '{fid}' step '{sid}' {block}{e.json_path[1:]}: {e.message[:110]}")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("docs", nargs="+", help="Topology/Layer/View/Interaction YAML files (repo-root-relative)")
    ap.add_argument("--root", default=".", help="repo root that all refs resolve against")
    ap.add_argument("--flows-dir", help="load *.flow.yaml under this directory for the cross-checks DG9–DG12 and interaction flow bindings (DG11, DG13)")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="skip flows under --flows-dir whose relative path matches GLOB (repeatable, e.g. 'negative/*')")
    args = ap.parse_args(argv)

    ctx = Ctx(args.root)
    if args.flows_dir:
        load_flows(ctx, args.flows_dir, args.exclude)
    for d in args.docs:
        rel = str(pathlib.Path(d))
        load_doc(ctx, rel, "<cli>")
    if args.flows_dir:
        cross_check_flows(ctx)

    if ctx.findings:
        print(f"FAIL — {len(ctx.findings)} finding(s):")
        for f in ctx.findings:
            print(f"  {f}")
        return 1
    kinds = [v[0] for v in ctx.cache.values() if v]
    print(f"OK — {len(kinds)} document(s) valid "
          f"({kinds.count('Topology')} topology, {kinds.count('Layer')} layer, "
          f"{kinds.count('View')} view, {kinds.count('Interaction')} interaction)"
          + (f" + flow cross-check ({len(ctx.flows)} flow(s))" if args.flows_dir else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
