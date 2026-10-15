Blurb: Qualify classical and PQC workflows, then add quorum and replicated operations behind separate evidence gates.

## Classical first release

The release gate covers the enforced gateway, documented algorithms, management roles, persistent retry limits, audit outcomes, encrypted recovery, language bindings, and developer/operator guides. The [verification page](verification.html) records current results and gaps.

## Post-quantum slice

<span class="status implemented">IMPLEMENTED</span>

ML-DSA-44/65/87 and ML-KEM-512/768/1024 now have gateway, management and runnable example paths. See [PQC verification](pqc-verification.html) for executed results. Remaining work includes HashML-DSA/context profiles, Go/Java application PQC bindings, hybrid protocols and PQC certificate workflows. These stay unqualified until end-to-end evidence exists.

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

## Credential lifecycle milestone

Implemented staged onboarding, private CLI saving, expiry, rotation, revocation, online administrator recovery, stopped-service recovery and guided console status. Qualification covers the flows described in [credential evidence](credential-verification.html). Encrypted external secret vaults, identity-provider integration and automatic renewal/notifications remain future work.
