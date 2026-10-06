Blurb: Complete the classical foundation, then add PQC, quorum, and replicated operations behind separate evidence gates.

## Classical first release

The release gate covers the enforced gateway, documented algorithms, management roles, persistent retry limits, audit outcomes, encrypted recovery, language bindings, and developer/operator guides. The [verification page](verification.html) records current results and gaps.

## Required follow-on · Post-quantum cryptography

<span class="status planned">PLANNED</span>

Add ML-DSA and ML-KEM after the classical release. Choose a supported engine build and qualify the native PKCS#11 interface, transport encoding, language bindings, mechanism discovery, key attributes, output sizes, independent verification, and negative cases.

ML-DSA signatures and ML-KEM key establishment have different purposes. Supporting one does not qualify the other. PQC claims require real end-to-end operations; UI switches and header constants are insufficient.

## Quorum ceremonies

<span class="status planned">PLANNED</span>

Introduce distinct authenticated approvers and bind their approvals to the exact operation, token/key identity, policy version, and expiry. Verify that ordinary PKCS#11 clients cannot bypass a required approval, and that a failed or replayed ceremony cannot become authorization.

## Replication and failover

<span class="status planned">PLANNED</span>

Define a supported replication/storage model, authoritative key identity, recovery domain, and split-brain behavior before increasing replicas. Qualify failed writes, stale replicas, interrupted failover, session recovery, policy/lockout consistency, and audit continuity.

## Shared network and native-host clients

<span class="status planned">PLANNED</span>

Add authenticated transport and application identity when clients move beyond the local pod. Native macOS/Windows modules and a shared lab need their own platform and access qualification. Do not expose the current Unix-socket trust model over unauthenticated TCP.

## Hardware comparison

Use the vendor-neutral compatibility tests as a starting point for a specific hardware product. Add its unique administration, domain backup, quorum, and certified-mode workflows only with source-backed vendor documentation and target evidence.
