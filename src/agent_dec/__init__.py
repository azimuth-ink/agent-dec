"""agent-dec — Deterministic Execution Certificates for hybrid LLM-agent workflows.

Reference tooling for the DEC open specification v0.2: the JSON Schema
(``dec_version`` "0.2"; "0.1" accepted with a warning), the offline verifier
(structural, flow binding — step 1b, signatures, disclosure, ND0 bit-replay,
and the conformance reading of a run's manifest against its declared flow),
the issuing authority (key lifecycle, trust bundle ``dec-trust/0.2``, and the
issuance-time policy gate including the flow-binding rules 2b-2e), and the
generator of the signed example runs.

Spec, schema, examples, and the companion preprint:
https://github.com/azimuth-ink/agent-dec
Archived: https://doi.org/10.5281/zenodo.21524087

Console entry points:
  dec-verify        — verify a run directory (step-*.dec.json + run.dec.json);
                      --flow-registry DIR enables the registry half of step 1b
                      and the conformance reading
  dec-authority     — init / rotate / revoke / register-flows / trust-bundle / status
  dec-make-example  — mint the signed example runs with a fresh ephemeral key

The canonical module sources live in the repository's ``tools/`` directory and
are mapped into this package at build time; ``spec/schemas/`` is likewise
mapped to ``agent_dec/schemas/``. Canonicalization is RFC 8785 via the
``rfc8785`` library.
"""

__version__ = "0.2.0"
