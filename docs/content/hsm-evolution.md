Blurb: Planned HSM controls and secure external access, with preservation requirements, design choices and acceptance gates.

<span class="status planned">PLANNED · NOT THE CURRENT DEPLOYMENT</span>

## Direction and current boundary

We will preserve the useful lab and improve it in reviewable stages. The [roadmap](roadmap.html) separates delivered capabilities from proposed milestones. This page records the planning requirements from the HSM-parity discussion. The original planning change added no runtime permissions. The later [P1 prototype](partitions.html) is an explicit disposable experiment; the default working deployment is unchanged.

Today, management requests authenticate a credential and role. Native applications use the forwarding socket, token PIN and enforced policy. In the default working profile, native audit actors identify server-side processes and token access follows the local PIN/policy contract. The opt-in P1/P2 profiles add application/owner attribution and scoped authority on fresh storage. Host, Docker and Kubernetes administrators remain trusted.

P1 provides bounded partition/application identity evidence; the fresh-store [P2 sign-only prototype](key-permissions.html) now adds trusted key identities and finite RSA/ML-DSA signing grants. Broader permissions and production adoption remain separate gates. A [disposable prototype](partitions.html) now tests the pinned p11-kit process model using registered workers, private partition stores and per-partition authority databases. Partition-local membership and console administration are implemented and tested. Central federation, remote native identity and production adoption remain open. A client-supplied name, environment category, PID, label or mutable `CKA_ID` is not sufficient proof of authority.

## Architecture choices

| Choice | Benefit | Cost or unresolved point |
| --- | --- | --- |
| Option 1 · Dedicated instances | Separate deployments, stores, sockets and credentials narrow participant sharing | More instances to operate; key permissions within one instance remain basic |
| Option 2 · Enforced partitions and registered workers — preferred direction | Scope management and native operations to authenticated applications/membership, preserving familiar client calls where feasible | Worker identity, admission, revocation and private store boundaries need a prototype and qualification |
| Option 3 · Principal-aware operation broker | Larger foundation for individual remote key sharing and per-operation policy | Native ABI, handle/session lifecycle and transport redesign require more compatibility work |

These are alternatives, not three delivered deployment modes. We must retain non-root workers, dropped capabilities and no ambient Kubernetes credentials on engine containers. Granting the engine root, SETUID or cluster-admin to simplify provisioning is not an accepted shortcut.

## Planned authority flow

<figure><img class="diagram" src="assets/planned-hsm-evolution.svg" alt="Planned only: external application identities use authenticated management or cryptographic interfaces, scoped authorization, approval policy, partition workers and independently witnessed audit"><figcaption>Planning view only. Management and cryptographic interfaces remain distinct; crypto transport and HTTPS operation contracts are open decisions. The <a href="architecture.html">current architecture</a> remains the implementation reference.</figcaption></figure>

The proposed enforcement context binds an authenticated application to current membership and allowed operations. Per-key policy also needs trusted logical key identity and complete create/copy/import/derive/unwrap/attribute-change coverage. Ephemeral handles never become durable authority. Discovery and every exposed function table must respect the same scope as key use.

Quorum would apply to defined sensitive operations. Distinct authorized approvers must bind consent to the exact target, permitted parameters, policy version, expiry and anti-replay context. Console-only approval is insufficient. Approval cannot make an unsupported mechanism work or relax a protected key's immutable restrictions.

## Preservation and migration contract

| Stage | Required behavior |
| --- | --- |
| Baseline | Record versions, identifiers, attributes, policy and authority state; verify token recovery and the separate management-state recovery plan |
| Development | Test candidates in disposable namespaces/storage with no working credentials or token-store mounts |
| Initial adoption | Create empty partitions and retain the existing store as a restricted legacy partition until migration is approved |
| Migration | Preserve keys, token PIN state, identities, credential lifecycle, audit, lockouts and reminders; do not silently replace keys or weaken non-extractability |
| Acceptance | Verify independent crypto results, cross-scope denials, revocation, outages and recovery before expanding admission |
| Rollback | Retain prior images/configuration and recovery evidence; return to a restricted legacy/isolated deployment without reopening unrestricted access |

The original token-store age archive is an engine/policy recovery artifact, not a complete platform backup. The later [complete platform recovery](platform-recovery.html) workflow now captures SQLite authority, audit, lockout and reminder state too, with cold activation and archived access invalidated. Live authority migration/merging and production cutover still require their own design and acceptance. Copying an archive or increasing Kubernetes replicas is not a replication protocol.

The preservation goal does not promise zero downtime. Controlled restarts, rediscovery and reconnection may be needed. Do not reset the working token/PVC to implement the plan. Hardware migration generates new protected keys and reissues certificates where required; the simulator archive is not a vendor cloning format.

## Secure external access gate

**Current:** the console is qualified through loopback HTTP forwarding; native clients use the private Unix socket. The standalone client can verify an already authorized HTTPS API, but that does not establish the server's remote security posture. No public exposure is activated by this plan.

**Planned requirements:**

- Unique authenticated identities per external system; applications do not share a human administrator credential.
- Verified encrypted transport and certificates. Choose where mutual TLS or another approved workload-identity method is required, including issuer trust, renewal and revocation.
- Default-deny scopes for application, partition, logical key and operation. Signing does not imply deletion, sharing, wrapping or administration.
- Defined grant/session/lease expiry and revocation, including operations initialized before revocation.
- Approved protocol parameters, bounded requests/concurrency, overload behavior and operation-appropriate replay/idempotency rules. An ambiguous result must not cause a blind mutation retry.
- Attributed audit without PINs, secret keys, plaintext or raw templates. Preserve the selected fail-closed and unresolved-outcome contract.
- Opt-in network configuration, with loopback remaining the default. Test real network enforcement rather than inferring it from a manifest.
- HTTPS browser support: explicit external-origin policy, secure cookies, CSRF controls and a narrow trusted-proxy boundary. Arbitrary forwarded headers must not determine an authentication-sensitive origin or scheme.

### Separate management and cryptographic interfaces

| Interface | Current contract | Planning state |
| --- | --- | --- |
| Management/observation | `/api/v1`: identities, token/key lifecycle, policy, recovery, audit, probes and reminders | Scope and harden an approved external HTTPS deployment; only existing routes remain published |
| Native cryptography | PKCS#11 over the private forwarding socket and qualified mechanisms | Design authenticated application admission and scoped native transport before external deployment |
| General HTTPS cryptography | No general REST signing/encryption service | Optional design decision: add narrow signing/encryption/wrapping/KEM operations only after a separate contract and security/interoperability tests |

New crypto endpoint names, wire formats and remote-client protocol are not selected; hypothetical routes do not belong in current OpenAPI. External qualification must accept an authorized client and reject invalid certificates, unknown identities, wrong scopes, expired/revoked grants, replayed approvals and excessive requests. Remote failure must not cause software-key fallback.

## Audit, recovery and availability gates

The [P3 implementation and rehearsal](witnessed-audit.html) provide bounded evidence for journal and witness protocols. [Unpartitioned enrollment and full cold recovery](audit-adoption.html) add fourteen-group local evidence, with separate [P1](p1-witness-recovery.html) and [P2](p2-witness-recovery.html) partition recovery profiles. Actual working-lab adoption and independently administered remote acceptance remain gated. For P3 promotion, a hash chain with its key/checkpoints beside the same mutable database does not establish independence from its owner. Define a separate witness/checkpoint trust domain. Demonstrate modification, omission, truncation and rollback detection while retaining intent before execution, completion afterward and uncertainty for interruptions. Classify critical, diagnostic and cleanup paths and their witness-outage behavior; do not silently drop audit or claim exactly-once execution.

For P4, define recovery domains, custody roles, provenance and approval semantics. Ciphertext authentication alone does not identify the producer. Verify recovered keys/attributes and independent operations, without silently rolling back current authority/audit state. Document reminder-date interpretation after restoring old PIN/token state.

For P6, select a supported replication design before adding replicas. Specify authoritative key identity, consistent membership/policy/lockouts, fencing, split-brain prevention and audit continuity. Publish measured recovery time/data-loss results against agreed RTO/RPO budgets. The current file store/SQLite deployment is not a qualified shared-write cluster.

## First bounded milestone

The [P1 prototype](partitions.html) implements the initial experiment with separate partition containers. It does not complete this entire acceptance gate or migrate the working lab.

The proposed P1 gate uses two disposable partitions and registered applications. Each can use its own objects. Neither can discover/use another's partition through any supported interface, even with foreign PINs, serials, identifiers or handles. Forged callers, unknown workers, PID/handle reuse, expired grants, mid-operation revocation and policy/audit outages must fail under the defined contract. Management requests must apply the same membership boundaries.

Preserve restrictive attributes, classical/PQC profiles, independent sessions, recovery and role/PIN distinctions. Measure latency distributions, throughput, CPU, memory, worker count and recovery under representative concurrency; agree budgets before rollout. No benchmark percentages, delivery dates or completed controls are established here.

## Materials and evidence

Each milestone ships synchronized developer/operator instructions, joining/onboarding/recovery, runnable labs with prerequisites/results/troubleshooting/cleanup, API/CLI reference, diagrams, threat assumptions and receipts. Retain legacy instructions until migration acceptance. Existing examples target implemented interfaces; future acceptance exercises are not runnable features yet.

**Implemented** means code exists; **tested** means named evidence passed; **simulated** identifies modeled behavior; **planned** is undelivered. CI for a documentation change checks the material, not P1–P7 implementation. Historical receipts keep their original dates/environments/source scope. Read [verification](verification.html) and [coverage](coverage.html) for delivered evidence.

## Open decisions

P1 registered-worker identity and P2 immutable logical-key binding have bounded implementations. Open decisions include authenticated remote workload identity, central federation, broader per-key permissions, the external crypto interface, administrator MFA, audit-witness ownership/outage policy, recovery-domain format, replication backend, target vendor/module/firmware/SDK, production resource/RTO/RPO budgets and migration. The [FIPS readiness assessment](fips-readiness.html) tracks module-boundary, certificate, approved-mode and laboratory decisions.
