Blurb: Reproducible checks, actual outcomes, and the limitations that remain after a successful local run.

## Evidence sources

Run `make check` for generated gateway/documentation/API consistency, Go tests and vet, and the TypeScript production build. Run `make qualify` in the disposable Kubernetes lab for actual engine operations and recovery.

The runtime report is `outputs/qualification.json`. It records completed acceptance groups, engine, transport, architecture, and time. A failed run stops before writing a new successful report; inspect the failing output and the timestamp of any previous report.

## Current local qualification

**All 11 runtime acceptance groups passed on the local ARM64 Kubernetes deployment.** The [saved evidence receipt](assets/qualification.json) records the actual engine, transport, time, image identities, source checks, browser checks, and limits. Its machine timestamp is UTC; the qualification run was on October 4, 2026 in America/New_York.

The result includes token initialization, OpenSC, protected attributes, process isolation, all three RSA sizes, SHA-256/384 PKCS#1 and PSS profiles, P-256/P-384 ECDSA and independently checked ECDH, the engine's limited OAEP profile, SHA-256/384, HMAC, RNG, independently checked AES wrapping, GCM tag rejection, and revocation of a pending signing operation. Python, Go, Java, OpenSSL-verified CSR, envelope encryption, native C buffer/handle checks, persistent lockout, role restrictions, and recovered-key signing also passed.

Go race checks on both host and Linux exercised management roles, cookie-origin rejection, lockout persistence, unresolved audit, authenticated recovery, wrong identities, corruption, traversal, links, duplicate entries, and a closed-audit-database refusal. A real policy-socket outage blocked an existing client and recovered after the socket was restored. Go vet, TypeScript/Vite, and all 29 documentation pages' links, anchors, offline index, and generated consistency checks passed.

## Browser verification

Desktop and mobile documentation layouts, light/dark themes, search, keyboard navigation, mobile navigation, and scrollable reference tables were inspected. The actual console rejected an invalid credential and cleared its input. Authenticated auditor views displayed real service data without exposing mutation controls; a temporary loopback-only read adapter supplied that test identity, then its identity was revoked.

Operator/security mutations were tested through the real management API. This is distinct from claiming automated browser execution of every PIN-changing or destructive operator form. Qualification of physical protections, CNI enforcement, AMD64 runtime, and future PQC/quorum/replication remains outside this result.

## Release qualification groups

| Group | Required evidence |
|---|---|
| Gateway and ABI | Discovery buffers, invalid handles, policy table, OpenSC, client mount isolation |
| Classical cryptography | Independent positive/negative checks for documented profiles |
| Language clients and PKI | Python, Go, Java, and independently verified certificate request |
| Operator controls | Multiple tokens, role separation, persistent retry limit and SO recovery |
| Failures | Blocked cryptographic operations under outages, session caps, measured latency, reset |
| Recovery | Encrypted backup, corruption rejection without replacement, recovered identity/attributes and signing |
| Documentation/console | Links, anchors, search, themes, responsive layouts, and usable operator flows |

A group is **tested** only when it appears in the saved successful report or a separately recorded verification artifact. The feature matrix's “implemented” label alone does not meet this gate.

## Scope of the result

Local qualification establishes the tested software behavior. It does not establish hardware tamper resistance, host-admin isolation, external audit immutability, certified operation, CNI NetworkPolicy enforcement, AMD64 runtime qualification, quorum, clustering, or PQC.

## Repeating checks

Retain the exact output and image IDs after a successful run. Repeat relevant checks when code, policy, engine, transport, storage, or client bindings change. Investigate failures before widening or repeating unrelated tests.
