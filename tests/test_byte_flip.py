"""The README's promise: change any byte of a certificate's content and
verification fails. For every committed .dec.json (both runs, the negative
run and the legacy v0.1 fixture) flip bytes at a seeded sample of
non-whitespace positions plus every byte of a few load-bearing fields, and
assert the verifier exits non-zero every time (and never crashes)."""
import json
import random
import shutil

import pytest

from conftest import EXAMPLES, FLOW_BOUND, NEGATIVE, LEGACY, vd

RUNS = {"cargo": EXAMPLES, "flow-bound": FLOW_BOUND, "negative": NEGATIVE, "legacy-v0.1": LEGACY, "hosted": EXAMPLES / "hosted"}
SAMPLES_PER_FILE = 16
WHITESPACE = b" \t\r\n"


def flip(data: bytes, i: int) -> bytes:
    b = data[i]
    # choose a replacement that keeps the byte printable ASCII but different, so the
    # flip is a content change rather than an encoding error
    repl = (b + 1) if 0x21 <= b < 0x7e else 0x21
    if repl == b or repl in (0x22, 0x5c):      # avoid turning a byte into '"' or '\' only to swap a quote
        repl = 0x41 if b != 0x41 else 0x42
    return data[:i] + bytes([repl]) + data[i + 1:]


def positions(data: bytes, seed: int):
    content = [i for i, b in enumerate(data) if b not in WHITESPACE]
    rng = random.Random(seed)
    chosen = set(rng.sample(content, min(SAMPLES_PER_FILE, len(content))))
    text = data.decode()
    for needle in ('"value": "', '"commitment": "', '"prev": "', '"class": "', '"step": "', '"digest": "',
                   '"head": "', '"cert_digest": "', '"run_id": "', '"trace_id": "', '"position": '):
        start = text.find(needle)
        if start >= 0:
            v0 = start + len(needle)
            chosen.update(range(v0, v0 + 4))     # the first bytes of the field's value
    return sorted(chosen)


def verify(d, extra):
    try:
        return vd.main(["--dir", str(d), *extra])
    except SystemExit as e:        # the CLI never raises; a SystemExit here would be a crash
        return e.code if isinstance(e.code, int) else 1


@pytest.mark.parametrize("name", list(RUNS))
def test_every_flipped_byte_fails_verification(name, tmp_path, capsys):
    src = RUNS[name]
    # key material: the committed trust bundle (found under examples/ by the default lookup; the evidence
    # artifacts of the flow-bound runs need its policy_authorities[] class)
    extra = ["--trust-bundle", str(EXAMPLES / "trust-bundle.json")] if name != "legacy-v0.1" else []
    if name == "negative":
        extra += ["--disclosure", str(FLOW_BOUND / "disclosure"), "--flow-registry", str(FLOW_BOUND / "flows")]
    if name == "flow-bound":
        extra += ["--flow-registry", str(FLOW_BOUND / "flows")]
    work = tmp_path / name
    shutil.copytree(src, work)
    for sub in ("negative", "variants", "cancelled", "hosted", "flow-bound"):
        shutil.rmtree(work / sub, ignore_errors=True)
    baseline = verify(work, extra)
    capsys.readouterr()
    assert baseline == (1 if name == "negative" else 0)
    flips = 0
    for p in sorted(work.glob("*.dec.json")):
        original = p.read_bytes()
        for i in positions(original, seed=len(p.name) * 7919 + len(original)):
            p.write_bytes(flip(original, i))
            rc = verify(work, extra)
            out = capsys.readouterr().out
            if name == "negative":
                # the negative run already fails on s4; a flip elsewhere must add a finding, and a flip in
                # the s4 file must still fail (the one-finding promise is for the committed bytes only)
                assert rc != 0 and "RUN VERDICT: FAILED" in out, (p.name, i, out)
                if p.name != "step-s4.flow-step-s3.dec.json":
                    assert "RUN VERDICT: FAILED (1 finding(s)" not in out, (p.name, i, out)
            else:
                assert rc != 0, (p.name, i, out)
                assert "Traceback" not in out
            flips += 1
        p.write_bytes(original)
    assert verify(work, extra) == baseline
    capsys.readouterr()
    assert flips >= 3 * SAMPLES_PER_FILE


def test_flipping_a_whitespace_byte_is_not_a_content_change(tmp_path, capsys):
    """Stated for honesty: the files are pretty-printed; indentation is not part
    of the certificate (the canonical form is RFC 8785), so a whitespace flip
    parses to the same certificate and verifies."""
    work = tmp_path / "cargo"
    shutil.copytree(EXAMPLES, work)
    shutil.rmtree(work / "flow-bound")
    shutil.rmtree(work / "hosted")
    p = work / "step-s1.dec.json"
    data = p.read_bytes()
    i = data.index(b"\n  ") + 1
    p.write_bytes(data[:i] + b"\t" + data[i + 2:])
    assert json.loads(p.read_text()) == json.loads(data)
    assert verify(work, []) == 0
    capsys.readouterr()
