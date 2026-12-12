Blurb: A capability matrix that separates working cryptography, operator simulation, and future features.

## The first-release contract

Applications use the legacy PKCS#11 function table. All 68 entries have typed gateway handlers. Twelve legacy operations are intentionally unsupported: saved operation state, sign/verify recovery, combined dual-operation updates, random seeding, and blocking slot-event waiting. Interface discovery returns gateway-owned 2.40, 3.0 and 3.2 tables. The 3.2 table adds enforced `C_EncapsulateKey` and `C_DecapsulateKey`; other newer cryptographic entrypoints return `CKR_FUNCTION_NOT_SUPPORTED`. No table exposes the backend.

This is a qualified subset for the documented workflows, not a claim of complete PKCS#11 3.x conformance. [Verification](verification.html) records which behaviors have actually passed.

| Capability | Delivery | Boundary |
|---|---|---|
| Token discovery, initialization, SO/user PINs | Implemented | SO administration enters through authorized management workflows |
| Sessions, object search and lifecycle | Implemented | Handles are local to an application and disappear on restart |
| RSA 2048/3072/4096, PKCS#1 and PSS signatures | Implemented | Qualified hash/parameter combinations are listed in mechanisms |
| RSA-OAEP | Implemented, limited upstream profile | SoftHSM 2.7.0 accepts SHA-1/MGF1-SHA1 and an empty label only |
| EC P-256/P-384, ECDSA and ECDH | Implemented | Profile and independent result checks determine qualification |
| AES-128/256 GCM and wrapping | Implemented | Exportability is explicit, including for wrapped output |
| SHA-256/384, HMAC, random generation | Implemented | Randomness comes from the software engine and host |
| Management identities and roles | Implemented | Separate from token PIN authentication |
| Individual credential lifecycle and onboarding | Implemented and tested workflows | Staged saving/activation, expiry, rotation, revocation and trusted recovery; not native per-key permissions |
| Personal PIN/credential reminders | Implemented, best effort | Dates only; console and optional desktop scheduling; no automatic rotation or guaranteed delivery |
| PIN retry limit and recovery | Implemented software policy | Persistent cross-process counter; host administrators remain trusted |
| Audit intent and completion | Implemented | Default local SQLite durability; opt-in witnessed profile below |
| age-encrypted backup and restore | Implemented | Quiesced store copy, authenticated staging, version validation |
| Original TLS/service configuration recovery | Implemented bounded local staging profile | [TLS/service recovery](tls-config-recovery.html): original trust/key/configuration validation, explicit isolated substitutions and read-only credential/readiness checks; no live activation |
| P1 partitioned witnessed recovery | Implemented bounded two-realm profile | [P1 recovery](p1-witness-recovery.html): explicit original ID/UID/application binding, fresh admission, six representative algorithm profiles and source fencing; P2 remains blocked |
| Witness-only recovery inspection | Implemented and locally tested | [Isolated recovery](witness-recovery.html): retained genesis and synthetic history, observer-only commits blocked, private-cluster restart/cleanup; v1 uses fixture TLS; copied-media recovery remains gated |
| Latency, unavailability, session limits, audit outage | Simulated | Controlled failure drills, not physical failure reproduction |
| Enforced application identity and partitions | Implemented and tested experimental P1 | Private stores, membership and registered workers have bounded functional and load/failure evidence. Working-lab adoption, remote native identity and production promotion remain planned |
| Per-key ownership and operation ACLs | Implemented and tested experimental P2 sign-only profile | Trusted logical identities and RSA/ML-DSA signing grants have bounded functional and load/failure evidence. Broader permissions and migration remain planned |
| Independently witnessed audit integrity | Implemented and tested bounded P3 | Fresh-store protocol plus unpartitioned enrollment/recovery; local ownership simulated. Remote acceptance and production promotion remain open |
| Exact-operation quorum and recovery domains | Planned · P4 | Defined approvers, anti-replay and recovery contracts require qualification |
| Secure external scanner reads | Implemented bounded P5 profile · qualification tracked separately | Dedicated mTLS listener, certificate-bound finite machine credentials, read scopes and limits; see [secure scanner](secure-scanner.html). Working-lab activation and broader external management remain gated |
| Authenticated external cryptographic access | Planned · P5; interface open | Native gateway design or optional HTTPS crypto API; no general REST crypto service exists today |
| Clustering and replicated failover | Planned · P6 | No qualified shared-write or failover model |
| ML-KEM-512/768/1024 and ML-DSA-44/65/87 | Implemented and tested on Linux ARM64 | Native 3.2 KEM and legacy pure signatures; see [PQC evidence](pqc-verification.html) |
| Physical tamper resistance and hardware entropy guarantees | Outside simulator scope | Cannot be created by the planned software controls |
| Formal cryptographic-module validation | Not claimed | Separate scoped validation effort; library choice and CI do not confer certification |

## Mechanism discovery is authoritative

Use `C_GetMechanismList` and `C_GetMechanismInfo` against the gateway. The displayed mechanisms are the intersection of the engine's capabilities and the current allowlist. An engine feature absent from the gateway is unavailable to applications.

An advertised mechanism alone is insufficient evidence. Its parameter profile, key attributes, error behavior, and application binding must also work. The [mechanism guide](mechanisms.html) explains these dependencies.

## What an operator simulation means

The lab enforces policy and records operations in software. It can teach a lockout or maintenance boundary and prove that ordinary clients encounter it. It cannot make that policy immutable to the owner of the host, the Docker engine, or the Kubernetes cluster.

## Implementation and promotion status

P1 partitions and membership, P2 sign-only permissions, complete platform recovery and the bounded P1/P2 load/failure profiles have implementations and named laboratory evidence. The default working deployment uses its existing local access model. Production promotion and migration require separate acceptance. The [P3 audit profile](witnessed-audit.html) has bounded implementation and runtime evidence. Its promotion and P4–P7 controls retain separate qualification gates. The [roadmap](roadmap.html) links the tracked backlog and the [HSM evolution plan](hsm-evolution.html) defines its acceptance requirements.


## P2 sign-only profile

The opt-in [P2 profile](key-permissions.html) supports managed RSA-2048/SHA-256 PKCS#1 and ML-DSA-65 signing plus scoped metadata. It denies general object lifecycle and other cryptographic operations. Legacy algorithm coverage above does not imply P2 authorization. The [P2 load/failure profile](p2-load-qualification.html) passed 19 bounded acceptance groups with six measured signing cohorts and 13 permission/outage cases. Go/Java P2 integration, broader permissions, sustained intended-environment load, independent review and migration remain open.


## FIPS validation planning

The [FIPS readiness assessment](fips-readiness.html) records an initial FIPS 140-3 Level 1 target for a defined software-module boundary. Current status is unvalidated. The provider-foundation experiment passed twelve bounded checks. Native routing, approved services, operating-environment eligibility and laboratory review remain tracked in the backlog. Explicit Level 1 profile admission is blocked by the server.


## Native EC provider integration

**Implemented and tested within the declared matrix.** The [EC provider receipt](fips-ec-provider.html) covers P-256/P-384 raw and hashed ECDSA, multipart and buffer retries, independent ECDH confirmation, invalid inputs, provider-failure rejection/recovery and pre-port persisted keys. The default and candidate providers have separate traces. Broader approved-service, key-bridge and operational-environment qualification remain open.


## Witnessed audit profile

The opt-in [P3 profile](witnessed-audit.html) provides sequenced journal records, separately retained signed checkpoints, observer authorization and an independent verifier. Ten local Kubernetes groups passed, including native signing, witness outages/cleanup, restart and offline credential recovery. Go tests cover journal tampering and stale snapshot rejection. Local witness ownership is simulated. The default lab retains local audit mode. The [unpartitioned enrollment/recovery suite](audit-adoption.html) passed fourteen local groups. The [continuous collector](audit-retention.html) provides a separate bounded asynchronous-custody slice and qualification register. Combined P1/P2 adoption, synchronous/zero-loss custody, independent remote acceptance and intended-environment promotion remain open.


## Opt-in stateful signatures

[LMS/HSS level 1 and XMSS-SHA2_10_256](stateful-signatures.html) add token-only single-part signing with witnessed index reservation, finite budgets, immutable non-extractable keys and complete-journal cold recovery. These require the explicit unpartitioned witnessed profile and compatible new images; the preserved working local-audit deployment does not expose them. Multilevel HSS, XMSS-MT, private import/export, session keys, P1/P2 combinations and writable authority resurrection are unsupported. The [32-group local receipt](assets/stateful-qualification.json), primitive/fence checks and exact-commit CI define the tested software-lab scope; production promotion remains separate.

The [stateful budget and rotation slice](lab-stateful-rotation.html) adds an authenticated journal-derived capacity report, configurable administrator warning thresholds, console notices and a planned replacement/cutover exercise. The [36-group local receipt](assets/stateful-operations-qualification.json) exercises both algorithms, witness outage and full recovery. Notices require an open console and do not rotate keys automatically. Independent remote authority/custody and working-lab enrollment remain separate gates.
