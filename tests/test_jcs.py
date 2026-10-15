"""Decision H: canonicalization is RFC 8785 via the rfc8785 library in the
verifier, the authority and the generator alike. The library's bytes for
every committed example payload are the bytes that were signed / committed
(re-verification passes), and the retired subset is shown to diverge on a
float case and a non-ASCII case."""
import json

import rfc8785
import pytest
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from conftest import EXAMPLES, FLOW_BOUND, NEGATIVE, LEGACY, da, vd


def retired_subset(obj) -> bytes:
    """The v0.1 tooling's 'JCS-compatible subset' (kept here only as a test
    oracle for what changed; see CHANGELOG)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def all_certificates():
    for d in (EXAMPLES, FLOW_BOUND, NEGATIVE, LEGACY):
        for p in sorted(d.glob("*.dec.json")):
            yield d, p


def test_tools_share_the_library():
    obj = {"b": [1.0, 1e-7, "é"], "a": {"￿": 1, "\U0001f600": 2}}
    assert vd.jcs(obj) == da.jcs(obj) == rfc8785.dumps(obj)


@pytest.mark.parametrize("d,p", list(all_certificates()), ids=lambda x: str(x).split("/")[-1])
def test_every_example_certificate_signature_verifies_with_library_canonicalization(d, p):
    cert = json.loads(p.read_text())
    if (d / "issuer-pubkey.pem").exists():                       # the legacy fixture: one key
        pub = load_pem_public_key((d / "issuer-pubkey.pem").read_bytes())
    else:                                                        # the examples: the trust bundle, class by kind
        bundle = json.loads((EXAMPLES / "trust-bundle.json").read_text())
        klass = vd.ISSUER_CLASS[vd.member_kind(cert) or "run"]
        pub = vd.bundle_class(bundle, klass)[(cert["issuer"]["id"], cert["issuer"]["key_id"])]["pub"]
    assert vd.verify_signature(cert, pub), f"{p} does not verify under rfc8785 canonicalization"


@pytest.mark.parametrize("d", [EXAMPLES, FLOW_BOUND])
def test_every_example_chain_digest_and_commitment_uses_library_bytes(d):
    members = sorted((json.loads(p.read_text()) for p in d.glob("*.dec.json") if p.name != "run.dec.json"),
                     key=lambda c: c["chain"]["position"])
    run = json.loads((d / "run.dec.json").read_text())
    prev = "genesis"
    manifest = iter(run["manifest"]["steps"])
    for c in members:
        assert c["chain"]["prev"] == prev
        prev = da.sha(rfc8785.dumps(c))               # digest over the SIGNED member, library bytes
        if "kind" in c:
            continue                                  # evidence artifacts: in the chain, not in the manifest
        assert next(manifest)["cert_digest"] == prev
        sid = c["subject"]["step_id"]
        for side in ("inputs", "outputs"):
            disc = json.loads((d / "disclosure" / f"{sid}-{side}.json").read_text())
            assert c[side]["commitment"] == da.sha(disc["salt"].encode() + rfc8785.dumps(disc["payload"]))
    assert run["head"] == prev


def test_method_artifacts_are_library_canonical_bytes():
    for p in (EXAMPLES / "methods").glob("*.json"):
        data = p.read_bytes()
        assert data == rfc8785.dumps(json.loads(data)), p
        assert not data.endswith(b"\n")


def test_float_case_is_why_the_subset_was_retired():
    # the v0.1 example's own disclosure payloads carried integral-valued floats
    payload = {"payload_limit": 18600.0, "current_load": 14288.0}
    assert rfc8785.dumps(payload) == b'{"current_load":14288,"payload_limit":18600}'
    assert retired_subset(payload) == b'{"current_load":14288.0,"payload_limit":18600.0}'
    assert rfc8785.dumps(payload) != retired_subset(payload)
    assert rfc8785.dumps({"x": 1e-7}) == b'{"x":1e-7}' != retired_subset({"x": 1e-7})
    # where the two agree (the value types inside the v0.1 certificate bodies), they agree byte for byte
    for obj in ({"temperature": 0.2, "top_p": 0.9}, {"probes": {"runs": 5, "agreement": 0.97}}, {"position": 4}):
        assert rfc8785.dumps(obj) == retired_subset(obj)


def test_non_ascii_case_is_why_the_subset_was_retired():
    # RFC 8785 sorts object keys by UTF-16 code units; the subset sorted by code point
    obj = {"￿": 1, "\U0001f600": 2}
    assert rfc8785.dumps(obj) == "{\"\U0001f600\":2,\"￿\":1}".encode("utf-8")
    assert retired_subset(obj) == "{\"￿\":1,\"\U0001f600\":2}".encode("utf-8")
    assert rfc8785.dumps(obj) != retired_subset(obj)
    # non-ASCII string VALUES are emitted as UTF-8 literals by both; control characters are escaped
    val = {"k": "café   \x1f"}
    assert rfc8785.dumps(val) == b'{"k":"caf\xc3\xa9 \xe2\x80\xa8 \\u001f"}' == retired_subset(val)


def test_commitment_over_non_ascii_payload_round_trips_through_verifier():
    payload = {"note": "café \U0001f600", "￿": 1, "\U0001f600": 2}
    commit, salt = da.salted_commitment(payload)
    assert commit["commitment"] == vd.sha(salt.encode() + vd.jcs(payload))
