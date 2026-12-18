Blurb: Preserve the working lab while qualifying stronger identity, custody, audit, availability and external-access controls.

## Planning state

<span class="status planned">PLANNED · DESIGN AND QUALIFICATION REQUIRED</span>

We intend to improve the existing lab incrementally. This roadmap records that direction; it does not activate partitions, per-key permissions, quorum, replication or public endpoints. The current lab remains a single-instance, locally forwarded service with a qualified PKCS#11 subset. Management roles and token PINs remain separate.

The preferred architecture uses **enforced partitions and server-owned application identities**. P1 registered workers and partition-local membership, P2 trusted sign-only key identities and their bounded load/failure profiles now have implementation and laboratory evidence. Central federation, production resource budgets, migration and the exact external cryptographic interface still require design review. Dedicated instances remain an interim isolation option; a principal-aware operation broker is a larger alternative. See the [HSM evolution plan](hsm-evolution.html) for choices, acceptance gates and open decisions.

**Durability incident and recovery:** the former working kind context no longer contained its HSM PVC. The owner accepted the November 21 encrypted archive as the recovery point. The [retained recovery profile](retained-recovery.html) now runs the restored local-audit lab on a dedicated host-backed Retain volume with a startup store guard, daily idle-only encrypted backup job, freshness reporting and a separate cold-restore proof. Missing post-snapshot changes remain unavailable. Off-device custody, PIN-backed private-key verification, and a qualified upgrade from the archived server image remain open. This is a local simulator continuity profile, not a hardware or host-independent assurance.

## Active operational improvement programme

The approved delivery order is **verifiable audit → secure scanner access → broader key permissions and quorum → qualified failover**. Release engineering, observability, updated guides and verified labs accompany every milestone. [P3 witnessed audit](witnessed-audit.html) now has a tested fresh-store profile, a local rehearsal and a documented remote witness deployment. Unpartitioned [existing-store enrollment and strict full recovery](audit-adoption.html) have fourteen-group local evidence; [P1 partitioned witnessed recovery](p1-witness-recovery.html) now adds a separate seven-group two-realm profile. [Continuous event-body retention](audit-retention.html) now has a separate twenty-group local rehearsal covering asynchronous custody, monitoring, restart and recovery after source-journal loss. Independent remote-environment acceptance, combined P2 recovery and actual working-lab enrollment remain pending. Host administrators remain trusted, and physical tamper protection remains a hardware assurance.

## Delivered baseline to preserve

| Capability | Current state | Evidence and limits |
| --- | --- | --- |
| Classical crypto, sessions and key/token lifecycle | Implemented and tested for documented profiles | [Coverage](coverage.html), [mechanisms](mechanisms.html), [verification](verification.html); not full standard conformance |
| ML-DSA-44/65/87 and ML-KEM-512/768/1024 | Implemented and tested for bounded profiles | [PQC evidence](pqc-verification.html); remaining bindings/protocols are unqualified |
| Individual credentials and onboarding | Implemented | Private saving, staged activation, rotation, expiry, revocation and [management recovery](credential-recovery.html) |
| Joining and algorithm discovery | Implemented and qualified workflows | [Joining](join-existing-lab.html), [probe](probe.html), [external client](external-probe.html); network and client authorization remain separate |
| PIN/credential reminders | Implemented, best effort | [Reminders](reminders.html): dates only, console notices and optional Codex desktop checks; no automatic secret rotation or guaranteed OS delivery |
| Complete platform recovery | Implemented and tested in disposable legacy/P1 stores | [Offline full snapshots](platform-recovery.html), fresh-storage activation, preserved audit/lockouts/reminders, invalidated archived access and a new private administrator credential |
| Audit and encrypted token recovery | Implemented with explicit boundaries | Local durable intent/completion by default; opt-in witnessed history and age-encrypted staged recovery; no vendor recovery-domain equivalence |

Automatic renewal, external secret-vault integration, identity federation, email/SMS delivery and unattended PIN rotation are not delivered by reminders.

## Preserve the current lab first

Before future migration, record current images, token serials, key identifiers, attributes, policy and management-state version. Verify encrypted token recovery in separate disposable storage and keep recovery credentials outside the archive. The original token-store age archive covers engine objects, policy and a manifest; it is **not a complete platform backup**. The new [offline platform archive](platform-recovery.html) also captures management state and supports cold recovery into fresh storage. It does not merge historical authority into a live deployment or perform migration/cutover.

Build and test changes in disposable namespaces first. Retain the existing store as a restricted legacy partition during an approved migration, rather than deleting or reinitializing it. Never weaken non-extractable attributes for convenience. Maintenance restarts may invalidate application sessions; document reconnection and rollback before rollout.

## Proposed milestone sequence

Production promotion of every milestone below remains **planned**. P1 has an [experimental partition/membership implementation](partitions.html), and P2 has an [experimental sign-only implementation](key-permissions.html). Both have bounded functional and load/failure evidence. A tested [P3 audit profile](witnessed-audit.html) with bounded unpartitioned enrollment/recovery and a separate [P1 witnessed recovery profile](p1-witness-recovery.html) is also available. Their broader promotion gates and the remaining P3–P7 gates describe evidence still to obtain. The order is a dependency guide, not a delivery-date commitment; target qualification accompanies each milestone.

| Milestone | Planned improvement | Required promotion gate |
| --- | --- | --- |
| P1 · Identity and partitions | Partition membership, private store/worker boundaries and authenticated native application admission | Two applications use their own partitions but cannot discover/use another's even with foreign PINs/identifiers; forged identity, revoked grants and interface bypasses fail |
| P2 · Key ownership and usage | [Experimental sign-only prototype](key-permissions.html): fresh-store logical identities, RSA/ML-DSA grants, console and [bounded load/failure evidence](p2-load-qualification.html); broader permissions remain planned | Signing permission does not imply deletion, sharing, wrapping or attribute changes; object creation/copy/import/derive/unwrap cannot escape policy |
| P3 · Verifiable audit | [Witnessed-audit profile](witnessed-audit.html), independent verifier, ten-group fresh-store, fourteen-group unpartitioned enrollment/recovery and twenty-group continuous-custody rehearsals tested. Independent remote acceptance, combined P2 recovery and working-lab adoption remain gated | Modification, omission, truncation and rollback are detected; witness outages and unresolved outcomes have tested contracts |
| P4 · Quorum and recovery custody | Distinct approvers, exact-operation authorization and defined recovery domains | Replayed, altered, expired or self-counted approvals fail on management and native paths; recovery preserves current authority, attributes and working operations |
| P5 · Secure external access | [Dedicated mTLS scanner profile](secure-scanner.html) implemented with separate qualification; broader management and cryptographic access remain planned | Verified transport, unique identities, scoped grants, expiry/revocation, limits and audit pass positive/negative tests; loopback stays the default |
| P6 · Replication and failover | A supported replication model for keys and authority metadata | Crash, stale-replica and network-partition tests prevent split-brain and preserve policy/membership/lockout/audit continuity; measure RPO/RTO against agreed targets |
| P7 · Target-product qualification | Versioned vendor/module/firmware/SDK profiles and production-oriented evaluation | Exact parameters, attributes, errors, concurrency, sustained load, recovery and failover work on the selected target; unsupported behavior stays visible |

P5 may start with a narrow read-only management surface after its identity, authorization and audit prerequisites pass. This does not approve privileged administration or cryptographic endpoints before their own gates pass. P6 must not be implemented by increasing replicas against the current SoftHSM file store and SQLite state.

## Secure external access is an explicit goal

The authenticated `/api/v1` API is currently management and observation, not a general REST signing/encryption service. The [dedicated scanner listener](secure-scanner.html) adds an opt-in, bounded mTLS machine-read profile. Full external management and an HTTPS console retain separate qualification gates.

We plan separate tracks:

- **Management:** approved HTTPS deployment, individual external-service identities, least-authority scopes, expiry/revocation and audit. Browser origins, cookies and trusted-proxy behavior must be qualified for HTTPS.
- **Cryptographic:** authenticated PKCS#11 transport, or separately designed narrow HTTPS crypto operations if selected. Protocol, routes and authentication remain open. Current OpenAPI contains no new general crypto REST endpoints.

Do not expose the Unix socket as unauthenticated TCP or publish the current pod HTTP listener to obtain this feature. See the [external-access gate](hsm-evolution.html#secure-external-access-gate).

## Documentation is part of each gate

Every milestone updates developer/operator guides, joining/onboarding/recovery, runnable labs, API/CLI references, diagrams, threat assumptions, troubleshooting and evidence together. Execute new commands in disposable lab state and retain working-lab instructions during migration. Promote **planned → implemented → tested** only with corresponding code and named evidence; retain **simulated** where behavior remains a training model.

## Assurance boundaries

This plan is not a claim of complete enterprise HSM software parity. [Hardware migration](migration.html) still requires target-specific qualification and new hardware-generated keys where applicable. Physical tamper resistance, hardware entropy and host-independent secret isolation remain outside the simulator. Formal module validation is a separate effort; established libraries and green CI do not confer certification.

## P1 experimental implementation

The [partition prototype](partitions.html) adds opt-in private stores and authority databases, registered application workers, per-call admission, expiry/revocation and partition-bound backups. It runs in disposable namespaces. [Partition-local membership and console administration](partition-membership.html) are now implemented and tested, including owner-bound grants and custody tombstones. The [P2 sign-only prototype](key-permissions.html) now adds fresh-store logical identities and per-key RSA/ML-DSA grants. Full central membership, broader key permissions, migration, production P2 performance targets and remote native identity remain planned. The working deployment keeps its current local access model.

## Bounded P1 load/failure evidence

The [lab profile](p1-load-qualification.html) adds measured 1/8/32-client workflows, cleanup and fault barriers, with provisional limits and exact receipts. It found and fixed stale session accounting and unreaped child processes. These results do not promote P1 to production or establish a sustained capacity SLA; intended-environment budgets, broader application counts and migration still need acceptance.


## Bounded P2 load and permission-failure profile

The [P2 laboratory profile](p2-load-qualification.html) measures RSA/ML-DSA signing and tests per-key access loss while other keys continue on the same and separate endpoints. It adds explicit acknowledgement barriers, lifecycle bypass attempts, cleanup and global outage/restart evidence on fresh storage. It does not promote P2 to production, establish sustained capacity, expand algorithm permissions or migrate the working lab.


## Tracked feature backlog

The GitHub issues below define scope and acceptance checks. Their open state tracks remaining delivery or qualification work. The [FIPS assessment](fips-readiness.html) explains the proposed validation target.

| Issue | Delivery state |
| --- | --- |
| [P5: Qualify secure read-only access for external scanners](https://github.com/fkadusei/pkcs11-soft-hsm/issues/1) | Bounded unpartitioned mTLS profile implemented with nineteen-group local evidence; intended-environment acceptance remains separate |
| [Add administrator MFA and identity-provider federation](https://github.com/fkadusei/pkcs11-soft-hsm/issues/2) | Planning and acceptance work |
| [P3: Implement independently witnessed audit integrity](https://github.com/fkadusei/pkcs11-soft-hsm/issues/3) | Fresh-store, unpartitioned and separate P1 enrollment/recovery rehearsals tested. Remote acceptance, combined P2 recovery and actual working-lab adoption remain gated |
| [P4: Add exact-operation quorum approvals and recovery custody](https://github.com/fkadusei/pkcs11-soft-hsm/issues/4) | Planning and acceptance work |
| [P2: Expand per-key permissions beyond the sign-only prototype](https://github.com/fkadusei/pkcs11-soft-hsm/issues/5) | Planning and acceptance work |
| [P6: Design and qualify replication and automatic failover](https://github.com/fkadusei/pkcs11-soft-hsm/issues/6) | Planning and acceptance work |
| [Integrate external secret custody and credential rotation](https://github.com/fkadusei/pkcs11-soft-hsm/issues/7) | Planning and acceptance work |
| [P7: Extend client interoperability, sustained load and hardware qualification](https://github.com/fkadusei/pkcs11-soft-hsm/issues/8) | Planning and acceptance work |
| [Add guided scanner onboarding and credential recovery in the console](https://github.com/fkadusei/pkcs11-soft-hsm/issues/9) | Planning and acceptance work |
| [Assess FIPS 140-3 Level 1 readiness and Level 2 feasibility](https://github.com/fkadusei/pkcs11-soft-hsm/issues/10) | Provider foundation and bounded native EC port implemented/tested. HSM readiness blocked pending remaining service, boundary and environment qualification |
| [Correct P1/P2 documentation status drift and publish the tracked backlog](https://github.com/fkadusei/pkcs11-soft-hsm/issues/11) | Documentation correction in this update |


## Working-lab adoption preparation

The [reviewable activation plan](activation-plan.html) now has a fresh encrypted working-store backup and isolated recovery evidence. The source retains local audit mode, its existing keys/PINs/authority and disabled scanner listener. Actual enrollment, dependency ownership, off-device custody, final maintenance boundary and endpoint admission remain separate actions. A witnessed full restore against the live witness fences the older source and must be treated as deliberate recovery/cutover.


## Supervision and activation readiness

[Startup supervision and preflight](supervision-preflight.html) add non-activating startup/enrollment/operation gates, image availability checks before maintenance, explicit pinned dependency profiles, owned witness/collector child recovery and opt-in boot templates. Local/default source activation remains unchanged. Host-login installation, off-device custody and intended-environment ownership/network acceptance remain separate actions.


## Working-lab dependencies staged; enrollment held

The [working-lab staging evidence](activation-plan.html#recorded-dependency-staging-and-refreshed-recovery) now includes a separate TLS witness/PVC at signed genesis, finite collector auditor/configuration, an unselected private draft profile and refreshed encrypted backup with isolated recovery/key-PIN continuity. The collector remains off and the source remains local. Owner-approved off-device custody, intended startup/network/monitoring acceptance, final maintenance/boundary review, live enrollment and the first witnessed archive/journal remain open. No scanner activation is bundled with this step.


## Operational acceptance automation

[Operational health and network qualification](operational-acceptance.html) now provides sanitized health alerts, deduplicated/retryable notification submissions, private non-installing startup/health drafts, a 21-group synthetic failure rehearsal and measured cross-node Service/Pod deny flows. Actual current policy metadata matches the tested shape. The working source remains local and unenrolled. Owner approval for permanent working-job installation, real login/reboot, unattended notification delivery, off-device custody and final enrollment review remain separate gates; the later temporary-job and interactive-display acceptance is recorded below. No independent administrative or physical assurance is added by same-laptop testing.


## Owner-authorized macOS software acceptance

The [temporary startup and interactive notification checks](operational-acceptance.html#authorized-macos-startup-job-acceptance) now have local evidence: 22 passing groups, exact temporary-job removal, private-cluster cleanup, source preservation and owner-confirmed desktop display. The port handoff defect was fixed and its failure evidence retained, alongside an unclassified intermediate startup failure. [Working startup/monitoring installation and server-only restart](operational-acceptance.html#working-installation-and-server-only-acceptance) subsequently passed. Actual macOS login/reboot, unattended display, off-device custody and the explicit enrollment window remain gated.


## Recovery custody preparation

A [two-drive recovery custody set](offdevice-custody.html) is prepared locally: retained encrypted platform snapshot/receipts, consistent encrypted witness identity/database snapshot, encrypted private TLS/service config, signed checkpoint and pinned software/source. The existing age identity remains outside the payload set. Trusted-digest and full decryption checks passed, with wrong-key/corruption/tampered-inventory regressions. Actual destination approval, off-device copy/unlock/PIN access and copied-media cold recovery remain unconfirmed; no custody flag or live enrollment is enabled. Later witnessed operation requires the format-2 publication/complete-journal recovery contract and updated witness custody.


## Isolated witness recovery qualification

Use [isolated witness recovery](witness-recovery.html) for authenticated witness-only restore, original signing identity/checkpoint continuity, commit-disabled inspection, measured network denial, disposable-pod restart and exact resource cleanup. It uses a private Kubernetes cluster and never enrolls or restarts the working lab. Local same-host testing does not confirm off-device custody or recovery of the separately encrypted TLS/service configuration.


## Original TLS and service configuration recovery

Use [the original TLS/service recovery profile](tls-config-recovery.html) to restore the original CA/leaf identity, service credentials and unselected activation draft into private disposable storage. It verifies original trust, exact byte preservation, explicit fixture-only relocation, credential lifecycle rejection and restart/cleanup. This does not enroll the working source, start its collector or confirm unavailable off-device custody.


## P1 partitioned witnessed recovery

The [P1 witnessed recovery profile](p1-witness-recovery.html) covers one immutable partition/application set per original stream, explicit restore/resume ID+UID confirmation, archived-authority revocation and fresh owner-bound native admission. Qualification uses synthetic private Kubernetes stores and never enrolls or restores the working lab. P2 logical-key recovery, independent remote/off-device custody and production promotion remain gated.


## Isolated TLS renewal and collector rotation

The [renewal qualification guide](tls-credential-renewal.html) exercises a controlled witness leaf/key replacement under unchanged CA/signing trust, finite collector credential activation/expiry/revocation/recovery, failure visibility and verified journal continuity in a private disposable Kubernetes cluster. It leaves working keys, PINs, credentials, profiles and PVCs unchanged. Hot reload, zero downtime, issuer/signing-key rollover, off-device custody and working-lab activation remain separate gates.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
