Blurb: Provision custody, separate authority, inspect evidence, and rehearse the recovery procedures you will need with hardware.

Already have an administrator running the service? Follow [Join an existing lab](join-existing-lab.html) for access approval, roles, credential delivery, connection setup and your first verified operation.

For the opt-in isolation experiment, follow the [P1 partition prototype](partitions.html): separate stores and administrator domains, registered application admission, revocation and verification. The default working lab remains on its existing access model.

For disaster-recovery rehearsal, follow [complete platform recovery](platform-recovery.html): a consistent encrypted engine/management snapshot, fresh storage, reviewed access and verified key continuity.

For opt-in P1 access, use [partition membership and console administration](partition-membership.html). Credentials, membership, application admission and token PINs have separate jobs.

Use [P1 load and failure qualification](p1-load-qualification.html) to reproduce the declared concurrent-client profile and interpret cleanup/resource evidence before adoption.

## Your learning path

| Stage | Practice | Completion evidence |
|---|---|---|
| Deploy | Confirm context, images, namespace, pod, and PVC | Ready workload and private storage mount |
| Provision | Create identities and initialize a token | Separate management roles, SO PIN, and user PIN |
| Govern | Keep restrictive key policy; enable only explicit lab exceptions | Rejected weakening and export attempts |
| Observe | Review operation intent, outcomes, and errors | Audit records correlated to the exercise |
| Recover | Back up, validate, restore, and verify a key | Independently verified post-restore operation |
| Drill | Induce lockout, unavailability, latency, and limits | Application recovery and deterministic reset |

Start with [the quickstart](quickstart.html), then [provisioning](provisioning.html), [policy](policies.html), and [recovery](recovery.html). Keep the [operations runbook](operations.html) available while performing drills.

## Management roles

**Administrator** manages people, deployment exercises, gateway restart, and all management actions. **Security officer** provisions tokens, changes policy, and performs authorized backup/recovery. **Operator** uses normal-user key workflows and PIN changes. **Auditor** reads token, policy, role, status, and audit metadata without key-operation privileges.

PKCS#11's SO and user roles remain distinct. The SO initializes the normal user PIN; it does not automatically become the user who can sign with a private key. Token/key workflows require the relevant token PIN as well as management authority. Backup, policy replacement, and restore instead use security management authority; restore also requires the separate age recovery identity.

## Treat recovery as part of custody

A successful backup creation is not proof of recovery. The exercise must restore into an accepted engine state, locate the same durable key identity, preserve attributes, and demonstrate a working operation. Store the age recovery identity separately from the encrypted backup and the lab PVC.

## Read audit states carefully

The service records an intent before execution. A completed record stores the return code, including failed engine operations. A denied record means the gateway rejected the request before delegation. An unresolved record means the outcome was not durably acknowledged; investigate before retrying mutations.

Application audit actors identify a server-side application process, not an individually authenticated human. Management records identify the management principal and role. The local database owner remains trusted.

## Kubernetes responsibilities

Monitor the pod and PVC, qualify the storage class, retain externally recoverable backups, and use the Recreate update strategy. Do not scale this store to multiple replicas to simulate clustering. Quorum and replication have their own future qualification gates.

## Operate post-quantum keys

Follow [PQC operations](pqc-operations.html) to upgrade the pinned engine and transport, explicitly enable mechanisms on an existing store, generate keys with named parameter sets, and prove encrypted recovery. Preserve the current PVC, roles and restrictive attributes. Use [PQC verification](pqc-verification.html) before activating a persistent application key.

## Inspect algorithm inventory and use

Run `make probe` or open **Algorithm probe** in the console. [The probe guide](probe.html) covers private PIN input, public versus authenticated inventory, named PQC mechanisms, full-history usage and uncertain outcomes. Use it alongside qualification and key-rotation evidence.

## Run the standalone external client

Use an existing read-role credential with `bin/hsm-probe --credential-file PRIVATE_FILE`; add an operating-role credential, token selector and private PIN file for authenticated key metadata. [External probe operations](external-probe.html) covers loopback/HTTPS access, CA trust, permissions, output custody, failures and live verification. The client creates no identities, keys or policy changes and never retries a failed PIN automatically.

## Manage individual access

Start with [guided onboarding](onboarding.html). Use [credential lifecycle](credentials.html) for private saving, rotation, explicit expiry, session invalidation, verification and cleanup. Follow [management recovery](credential-recovery.html) for lost or expired access. The [credential evidence register](credential-verification.html) distinguishes host checks, isolated recovery and preservation of the working lab.

## Persist the management credential selection

After saving or rotating an individual credential, run:

```sh
./scripts/labctl configure --credential-file /private/path/current-admin.key
make status
```

The checkout’s private `.lab/management-profile.json` holds a context-bound reference, not the credential. Lifecycle status, audit, probes, monitoring and diagnosis reuse it across terminal sessions and reboots; explicit `HSM_CREDENTIAL_FILE` takes precedence. Configured credential errors fail visibly, without bootstrap fallback. Run `make start` to establish the website connection after reboot, and reconfigure the path after rotation or recovery.

## Rotation reminders

Use [PIN and credential reminders](reminders.html) for a personal 30-day rotation schedule, seven-day warnings, console notices and an optional Codex desktop check. Reminders store dates, not PINs, and never change secrets automatically. Unknown PIN dates remain explicitly unknown.

## Operate the current lab during planning

Continue the current local, single-instance workflow. The [roadmap](roadmap.html) does not authorize publishing the listener, raising replicas, resetting storage or changing existing PINs/credentials. Before future rollout, verify separate recovery of engine and management state, test candidates in disposable storage, retain a restricted legacy partition and agree a rollback/reconnection procedure. [External exposure](hsm-evolution.html#secure-external-access-gate) is opt-in only after its controls pass qualification.


## Operate the P2 prototype

Use [P2 per-key signing access](key-permissions.html) for fresh-store provisioning, owner/grant administration in the console, expiry/revocation, retirement and full cold recovery. The working lab remains in its current mode; no migration or PIN change is performed.


## P2 permission failures under load

Use [P2 load and permission-failure qualification](p2-load-qualification.html) for acknowledgement barriers, unaffected-key continuity, lifecycle denials, global outages, cleanup and restart evidence. It has its own declared resource envelope and does not migrate the working lab.


## FIPS readiness planning

Read [FIPS readiness and target levels](fips-readiness.html) for the proposed Level 1 software-module target, Level 2 feasibility boundary and the required module/provider, approved-service, deployment and laboratory evidence. Current deployment status is unvalidated.


## FIPS provider-foundation rehearsal

Follow [the provider-foundation procedure](fips-readiness.html#run-the-provider-foundation) for the isolated build, thirteen acceptance checks, early profile-admission failures and evidence interpretation. The guide records the remaining native routing and validation gates.


## Provider-aware ECDSA and ECDH

Follow [native EC provider qualification](fips-ec-provider.html) for P-256/P-384 signing, ECDH, independent verification, injected failures and persisted-key continuity. The normal lab uses the default provider. The candidate FIPS provider runs only in disposable qualification state. Status identifies `provider-ec-v1`, while the product's validation status remains unvalidated.


## Operational assurance programme

The next delivery sequence is witnessed audit, secure scanner access, broader per-key controls and quorum, then qualified failover. The [witnessed-audit guide](witnessed-audit.html) records the first milestone's protocol, local/remote trust boundaries and acceptance gates. The bounded P3 audit profile has passed local qualification. Later milestones retain their individual gates. Existing lab instructions continue to apply.

## Enroll and recover witnessed stores

Use [audit inspection, explicit enrollment and witnessed full recovery](audit-adoption.html) for the unpartitioned store. Plan downtime, retain a pre-enrollment archive, provision the original pinned witness and keep complete journal custody outside the source. Format-2 recovery rejects missing history, revokes archived access, fences the old writer and retains pending targets for explicit resumption. The guide includes commands, verification and cleanup. Installing this code does not enroll the working lab. Combined P1/P2 adoption/recovery and independent remote acceptance remain gated.

## Continuous audit custody

Use [continuous audit retention](audit-retention.html) for the read-only collector, private credential setup, start/stop/status commands, bounded journal API, health/metrics alerts and recovery from retained event bodies. Copying is asynchronous and a missing tail still blocks strict recovery. The local rehearsal models separate ownership; the working lab remains in local audit mode until explicit adoption.


## Dedicated external scanner access

Use [the secure scanner guide](secure-scanner.html) for the opt-in mTLS listener, certificate-bound machine credentials, narrow scopes, private staged saving, rotation/expiry/revocation, request limits and independent probe verification. The profile requires an unpartitioned witnessed store and has a separate OpenAPI. Human console credentials and token PINs keep their existing workflows. Installing the code does not enable a listener for the working lab.


## Working-lab activation preparation

Follow the [working-lab activation plan](activation-plan.html) for fresh encrypted backup custody, isolated recovery acceptance, existing-key/PIN preservation, operator decisions and ordered enrollment/retention/scanner gates. Preparation does not bind the live store or publish an endpoint. A witnessed full restore against the live witness fences its older writer and is not a parallel rehearsal.


## Dependency supervision and activation preflight

Use [startup supervision and preflight](supervision-preflight.html) for stage-specific readiness, pinned witness/collector profiles, image checks before maintenance, owned-child recovery and opt-in boot templates. The default local lab is unchanged; configuring supervision does not enroll a store. Metadata reads can advance audit observations, but the preflight changes no keys, PINs, roles, policy or workload state.


## Current working-lab staging boundary

The [recorded staging and recovery procedure](activation-plan.html#recorded-dependency-staging-and-refreshed-recovery) now covers a separate TLS witness/PVC, a securely saved finite collector auditor, private draft profile and refreshed encrypted backup/recovery rehearsal. Existing token keys/PINs and human access remain intact. The source still uses local audit, the collector is not running, and the draft is not selected for startup. Off-device custody is explicitly unconfirmed; live enrollment and post-enrollment recovery evidence remain separate acceptance gates. Use `preflight --profile FILE --stage activation --json`; a nonzero result for the documented custody/future-catch-up gates is expected at this stage.


## Operational health and owner acceptance

Use [operational acceptance and alerts](operational-acceptance.html) for read-only health, sanitized/deduplicated notification attempts, private non-installing startup/health drafts and synthetic network-enforcement qualification. Actual desktop display, host-job registration, login/reboot and off-device custody remain explicit owner gates. The working source stays in local audit mode and the collector stays off until separately accepted enrollment.


The [authorized macOS acceptance](operational-acceptance.html#authorized-macos-startup-job-acceptance) now records a temporary synthetic startup job running and being removed, with the working source preserved, plus owner-confirmed interactive desktop delivery. Generated drafts pin their selected port. Working-job installation and server-only restart later passed; actual macOS login/reboot, unattended delivery and off-device custody remain open. See [current working acceptance](operational-acceptance.html#working-installation-and-server-only-acceptance).


## Off-device recovery custody

Use [the two-drive custody guide](offdevice-custody.html) for the prepared encrypted platform/witness/config payload set, separate existing recovery identity/PIN custody, independently trusted inventory digest, safe byte/decryption checks and copied-media cold-recovery acceptance. Preparation leaves the live source local and does not copy to an unapproved destination or mark custody complete. A pre-enrollment format-1 kit must later be refreshed for the witnessed format-2/journal recovery contract.


## Isolated witness recovery qualification

Use [isolated witness recovery](witness-recovery.html) for authenticated witness-only restore, original signing identity/checkpoint continuity, commit-disabled inspection, measured network denial, disposable-pod restart and exact resource cleanup. It uses a private Kubernetes cluster and never enrolls or restarts the working lab. Local same-host testing does not confirm off-device custody or recovery of the separately encrypted TLS/service configuration.


## Original TLS and service configuration recovery

Use [the original TLS/service recovery profile](tls-config-recovery.html) to restore the original CA/leaf identity, service credentials and unselected activation draft into private disposable storage. It verifies original trust, exact byte preservation, explicit fixture-only relocation, credential lifecycle rejection and restart/cleanup. This does not enroll the working source, start its collector or confirm unavailable off-device custody.


## P1 partitioned witnessed recovery

The [P1 witnessed recovery profile](p1-witness-recovery.html) covers one immutable partition/application set per original stream, explicit restore/resume ID+UID confirmation, archived-authority revocation and fresh owner-bound native admission. Qualification uses synthetic private Kubernetes stores and never enrolls or restores the working lab. P2 logical-key recovery, independent remote/off-device custody and production promotion remain gated.


## Isolated TLS renewal and collector rotation

The [renewal qualification guide](tls-credential-renewal.html) exercises a controlled witness leaf/key replacement under unchanged CA/signing trust, finite collector credential activation/expiry/revocation/recovery, failure visibility and verified journal continuity in a private disposable Kubernetes cluster. It leaves working keys, PINs, credentials, profiles and PVCs unchanged. Hot reload, zero downtime, issuer/signing-key rollover, off-device custody and working-lab activation remain separate gates.


## Stateful signature profile

Start with [stateful exhaustion, retirement and rotation](stateful-signatures.html#operator-exhaustion-retirement-and-rotation), then [strict source recovery](stateful-signatures.html#operator-recover-the-source-safely). Reserve capacity for recovery/rotation and keep the surviving original witness plus the complete independently retained journal. [Authority loss](stateful-signatures.html#authority-loss-and-coordinated-rollback) requires replacement keys; recovering an old witness for inspection does not authorize further signing. Run the disposable qualifier and inspect its cleanup/preservation receipt before any separately approved deployment. The working lab remains in local audit mode.

Open **LMS & XMSS budgets** in an enabled console, or read `GET /api/v1/stateful/budgets` with an authenticated management credential. The dashboard shows verified journal capacity and warnings; confirm object labels separately with the token user PIN. The administrator may change warning thresholds, while an auditor may inspect them. Follow [the rotation lab](lab-stateful-rotation.html) for replacement creation, independent public-key verification, application cutover and old-key retirement. A budget read failure is an authority issue, not a zero-use or healthy result.
