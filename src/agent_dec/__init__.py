"""agent-dec — Deterministic Execution Certificates for hybrid LLM-agent workflows.

Reference tooling for the DEC open specification v0.2 (revision of
2026-10-11): the JSON Schema (``dec_version`` "0.2"; "0.1" accepted with a
warning; step certificates, run certificates, authorization and completion
evidence, the human_approval attestation), the offline verifier (structural
across kinds, flow binding — step 1b, reference integrity — step 1c, effect
evidence — step 1d, signatures by issuer class, disclosure, ND0 bit-replay,
and the conformance reading of a run's manifest against its declared flow
with declared degradation), the issuing authority (key lifecycle, trust
bundle ``dec-trust/0.2`` with ``policy_authorities[]`` and ``approvers[]``,
and the issuance-time policy gate including the flow-binding rules 2b-2e and
the effect-step rules 2f-2k), and the generator of the signed example set.

Spec, schema, examples, and the companion preprint:
https://github.com/azimuth-ink/agent-dec
Archived: https://doi.org/10.5281/zenodo.21524087

Console entry points:
  dec-verify        — verify a run directory (*.dec.json chain members + run.dec.json);
                      --flow-registry DIR enables the registry half of step 1b
                      and the conformance reading; --trust-bundle, --approvals,
                      --runs-dir, --disclosure feed steps 1c/1d
  dec-authority     — init / rotate / revoke / register-flows / init-policy-authority /
                      register-approver / trust-bundle / status
  dec-make-example  — mint the signed example runs with a fresh ephemeral key

As of 0.3.0-dev (unreleased) the package also carries the runtime adapter:
``agent_dec.runtime`` (``Recorder``: step / authorize / effect / close at
any runtime's step boundaries), ``agent_dec.flow_runner`` (``FlowRunner``,
a minimal declared-flow runner) and ``agent_dec.adapters.langgraph`` (the
LangGraph binding; optional extra ``agent-dec[langgraph]``). See
``docs/runtime-adapter.md`` and ``docs/adr/``.

The canonical module sources live in the repository's ``tools/`` directory and
are mapped into this package at build time; ``spec/schemas/`` is likewise
mapped to ``agent_dec/schemas/``. Canonicalization is RFC 8785 via the
``rfc8785`` library.
"""

__version__ = "0.2.0"
