#!/usr/bin/env python3
"""CI check for the governed diagram documents under docs/diagrams/.

1. SOURCE integrity — every file recorded in docs/diagrams/SOURCE (the
   vendored diagram.spec/v0.2 + flow.spec/v0.2 schemas and the vendored
   validator tools/vendor/validate_diagram.py) has the recorded sha256, so the
   copies cannot drift from the pinned polydiagram commit unnoticed.
2. Validation — the component topology (dec-components.topology.yaml) and the
   two Interaction documents (dec-issuance / dec-verification) are validated
   with the vendored polydiagram validator itself (rules DG1-DG11; DG11 binds
   every participant to a topology node, every message to a participant, and
   requires strictly increasing seq). Nothing is reimplemented here.
3. Mermaid status — docs/architecture.md carries no Mermaid sequenceDiagram
   any more (resolution F: the Interaction documents supersede them); the
   state and chain sketches that remain are not sequence diagrams.

Exit 0 only if all three hold.
"""
import hashlib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
DIAGRAMS = ROOT / "docs" / "diagrams"
SOURCE = DIAGRAMS / "SOURCE"
VENDORED_VALIDATOR = ROOT / "tools" / "vendor" / "validate_diagram.py"
VENDOR_HEADER_LINES = 2
DOCS = [
    "docs/diagrams/dec-components.topology.yaml",
    "docs/diagrams/dec-issuance.interaction.yaml",
    "docs/diagrams/dec-verification.interaction.yaml",
]


def read_source():
    """-> (commit, [(sha256, local path, upstream path)])."""
    commit, files = None, []
    for line in SOURCE.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("commit:"):
            commit = line.split(":", 1)[1].strip()
            continue
        parts = line.split()
        if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            raise SystemExit(f"SOURCE: malformed record: {line}")
        files.append(tuple(parts))
    if not commit or not files:
        raise SystemExit("SOURCE: missing commit line or file records")
    return commit, files


def vendored_bytes(path: pathlib.Path) -> bytes:
    data = path.read_bytes()
    if path == VENDORED_VALIDATOR:
        lines = data.split(b"\n", VENDOR_HEADER_LINES)
        if len(lines) < VENDOR_HEADER_LINES + 1 or not all(l.startswith(b"# ") for l in lines[:VENDOR_HEADER_LINES]):
            raise SystemExit(f"{path}: expected a {VENDOR_HEADER_LINES}-line '# vendored from' header")
        return lines[VENDOR_HEADER_LINES]
    return data


def check_source() -> int:
    rc = 0
    commit, files = read_source()
    for digest, local, upstream in files:
        p = ROOT / local
        if not p.exists():
            print(f"FAIL SOURCE: {local} missing")
            rc = 1
            continue
        got = hashlib.sha256(vendored_bytes(p)).hexdigest()
        if got != digest:
            print(f"FAIL SOURCE: {local} sha256 {got[:16]}… != recorded {digest[:16]}… ({commit} {upstream})")
            rc = 1
        else:
            print(f"OK   SOURCE: {local} matches {commit}:{upstream}")
    header = VENDORED_VALIDATOR.read_text().splitlines()[0]
    if commit.split("@")[-1] not in header or "vendored from" not in header:
        print(f"FAIL SOURCE: {VENDORED_VALIDATOR.relative_to(ROOT)} header does not name {commit}")
        rc = 1
    return rc


def load_vendored_validator():
    """The vendored validator resolves its schemas relative to its own
    location (package layout: schemas/ beside the module). Execute it with
    __file__ pointed into docs/diagrams/ so it picks up the vendored schemas
    under docs/diagrams/schemas/ — one copy of each, recorded in SOURCE —
    without a second copy beside the module."""
    src = VENDORED_VALIDATOR.read_text()
    ns = {"__name__": "validate_diagram", "__file__": str(DIAGRAMS / "validate_diagram.py")}
    exec(compile(src, str(VENDORED_VALIDATOR), "exec"), ns)
    return ns


def check_mermaid() -> int:
    text = (ROOT / "docs" / "architecture.md").read_text()
    seq = len(re.findall(r"^\s*sequenceDiagram\b", text, re.M))
    other = re.findall(r"^```mermaid\s*\n\s*(\w[\w-]*)", text, re.M)
    if seq:
        print(f"FAIL docs/architecture.md: {seq} Mermaid sequenceDiagram block(s) remain; "
              "they are superseded by docs/diagrams/*.interaction.yaml (resolution F)")
        return 1
    print("OK   docs/architecture.md: Mermaid sequence diagrams superseded by the Interaction documents "
          f"(none remain; remaining Mermaid blocks: {', '.join(other) or 'none'} — not sequence diagrams)")
    return 0


def main(argv=None) -> int:
    rc = check_source()
    vd = load_vendored_validator()
    print(f"validating {len(DOCS)} document(s) with the vendored polydiagram validator (DG1-DG11):")
    rc |= vd["main"](["--root", str(ROOT), *DOCS])
    rc |= check_mermaid()
    return rc


if __name__ == "__main__":
    sys.exit(main())
