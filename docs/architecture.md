# agent-dec Architecture

Component and interaction documentation for the DEC reference implementation.
Normative definitions live in [`../spec/01-certificate-format.md`](../spec/01-certificate-format.md)
and [`../spec/02-issuing-authority.md`](../spec/02-issuing-authority.md); this
document is explanatory. The component topology is also expressed as a
**governed diagram document** — [`diagrams/dec-components.topology.yaml`](diagrams/dec-components.topology.yaml),
conforming to the companion Polydiagram diagram language (`diagram.spec/v0.1`)
and validated in CI — the sequence diagrams below are Mermaid because no
governed *interaction* view exists yet in that language (an open question
recorded there).

## Components

| Component | Role | Reference code |
|---|---|---|
| Agent runtime | Executes the hybrid step DAG; calls the authority at step boundaries | (adapter contract, spec/01 §Adapters) |
| Issuing authority | Policy gate + signing; computes chain fields; owns run chain state | `tools/dec_authority.py` (`Authority`) |
| Key provider | Custody abstraction: dev = files, production = KMS/HSM | `KeyProvider` / `FileKeyProvider` |
| Method registry | Digest → runtime-profile map; registering = the review event | JSON, Git-authoritative |
| Certificate store | Append-only home for issued certs (filesystem in the reference) | demo writes per-run dirs |
| Trust bundle | Published keys with status + validity windows (`dec-trust/0.1`) | `AuthorityStore.trust_bundle()` |
| Verifier | Offline: structural, signatures, disclosure, ND0 replay | `tools/verify_dec.py` |
| Transparency log | Future hardening rung; integration point is `run.transparency_log` | out of scope v0.1 |

## Issuance (per step)

```mermaid
sequenceDiagram
    autonumber
    participant AR as Agent runtime
    participant AU as Issuing authority
    participant MR as Method registry
    participant KP as Key provider (KMS/HSM)
    AR->>AU: step boundary: subject, method{ref,version,digest},<br/>commitments, environment, evidence
    AU->>AU: assemble cert; chain.position/prev from own run state
    AU->>MR: lookup method digest
    alt class = ND0 and digest not registered to det-runtime profile
        AU-->>AR: PolicyError (reason) — caller may degrade claim (e.g. ND2)
    else class ND1–ND3 without environment.model
        AU-->>AR: PolicyError (reason)
    else policy satisfied
        AU->>AU: schema-validate assembled cert
        AU->>KP: sign( JCS(cert minus signature) )
        KP-->>AU: Ed25519 signature
        AU-->>AR: signed step certificate
        AU->>AU: advance chain: prev = sha256(JCS(signed cert))
    end
```

The two load-bearing details: **chain fields are computed by the authority**,
never accepted from the caller, so ordering cannot be fabricated; and the
**refusal carries a reason**, so a runtime can degrade the claim (re-issue the
step as ND2-attested) instead of failing the step — the graceful-degradation
hook adapters build against.

## Run closure

```mermaid
sequenceDiagram
    autonumber
    participant AR as Agent runtime
    participant AU as Issuing authority
    participant CS as Certificate store
    AR->>AU: close run(run_id, agent_version)
    AU->>AU: manifest = [step_id, class, cert_digest]*; head = digest of final step
    AU->>AU: sign run certificate (same sign-then-digest rule)
    AU-->>AR: run certificate
    AR->>CS: append step certs + run cert
```

## Verification (offline)

```mermaid
sequenceDiagram
    autonumber
    participant V as Verifier
    participant TB as Trust bundle
    participant CS as Certificate store
    participant MA as Method artifacts
    V->>CS: load step-*.dec.json + run.dec.json
    V->>V: schema; chain arithmetic; manifest/head binding
    V->>TB: resolve (issuer.id, key_id)
    alt key unknown / revoked / issued_at outside window
        V->>V: FAIL (named reason)
    else resolved
        V->>V: verify Ed25519 over JCS(cert minus signature)
    end
    opt disclosure provided (payload + salt)
        V->>V: recompute salted commitments per field
    end
    opt ND0 with disclosed inputs
        V->>MA: fetch method by digest
        V->>V: bit-replay in mini det-runtime; compare outputs
    end
    V->>V: per-step verdict; run verdict = weakest step
```

## Key lifecycle

```mermaid
stateDiagram-v2
    [*] --> active: init / rotate (new key_id)
    active --> retired: rotate (not_after stamped)
    active --> revoked: revoke
    retired --> revoked: revoke
    note right of retired
        verifies certs whose issued_at
        falls inside [not_before, not_after]
    end note
    note right of revoked
        fails ALL certs, regardless of
        timestamps (compromise semantics)
    end note
```

## Chain structure

```mermaid
flowchart LR
    G((genesis)) --> S1
    subgraph RUN["run r-… (hybrid DAG, linearized)"]
      S1["s1 · ND0<br/>certified — replayable"]
      S2["s2 · ND2<br/>attested — conformance"]
      S3["s3 · ND0<br/>certified — replayable"]
    end
    S1 -- "chain.prev = sha256(JCS(signed s1))" --> S2
    S2 -- "chain.prev = sha256(JCS(signed s2))" --> S3
    S3 -- head --> RC["run certificate<br/>manifest: digests of s1..s3<br/>signed"]
```

Sign-then-digest rule everywhere: the signature covers the canonical form
*without* `signature`; the chain digest covers the canonical form *with* it —
so the chain protects the signatures too. The paper's Figures 1–2 render the
chain/boundary structure and this dataflow for the PDF form of the record.
