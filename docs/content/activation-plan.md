Blurb: Review working-lab readiness, encrypted backup evidence, isolated recovery, custody and staged activation without changing keys or PINs.

**Recovery status:** this staged activation profile was prepared for the former working PVC, which is no longer present in its saved kind context. The lab has been recovered from the accepted November 21 archive onto a new [retained host-backed PVC](retained-recovery.html). Do not reuse the former PVC binding, collector source, custody attestations or enrollment plan against the recovered store. This page remains historical staging evidence until a fresh boundary review, current backup and independent custody are completed.

<span class="status implemented">DEPENDENCIES STAGED · LIVE ENROLLMENT NOT PERFORMED</span>

## Decision and scope

Prepare the existing unpartitioned lab for witnessed audit, continuous journal retention and the read-only scanner API. Preparation consists of a fresh encrypted whole-platform backup, recovery into an isolated new PVC/cluster, preservation checks and this reviewable sequence. The recorded staging run also provisions a separate TLS witness and a dedicated finite collector auditor, with private draft configurations. It does not enroll the source, start collection, enable scanner access, rotate existing credentials/PINs or replace the working management profile.

The proposed first activation is a **local training rehearsal**: a separate witness namespace/PVC, journal custody outside the source store, and a loopback scanner endpoint. The same laptop/Kubernetes administrator controls these components, so ownership separation is simulated. Independent remote witness/custody and private-network scanner publication require their own owner, PKI, network and recovery acceptance. Host administrators remain trusted, physical assurances are unchanged, and the product remains FIPS-unvalidated.

## Preparation evidence and custody

The original [working-store preparation receipt](assets/activation-preparation.json) records **10 passing checks** against the source image based on `8ffde9c`. The [refreshed backup/recovery receipt](assets/activation-preparation-refresh.json) records a new ten-check rehearsal against runtime `7ecf600`, after staging the dedicated collector identity. It covers **10 initialized tokens**, **11 visible slots** and **4 management identities**, with existing identities unchanged; the additional identity is the finite collector auditor. Recovery authenticated all recorded engine files and verified the same protected RSA-2048 key using its existing PIN, in both source and isolated recovery. It records sanitized outcomes and image/source scope, with no PIN, key, credential, token selector or private path. Detailed receipts, archive selection and recovery-identity references remain private on the laptop, outside the checkout. An ignored `.lab/activation-preparation.json` pointer locates that private selection; it contains references, not secret values.

| Material | Required custody |
| --- | --- |
| Encrypted platform archive and backup receipt | Private preparation directory outside the checkout/source PVC; retain its expected ciphertext digest independently |
| Age recovery identity | Separate private recovery-identity directory; never inside the archive, source PVC, console, Git or a ticket |
| Rehearsal administrator access | Temporary private files only, invalidated by deleting the isolated rehearsal environment after acceptance |
| Working administrator credential and token PINs | Existing custody; no rotation, recovery or reconfiguration during preparation |
| Staged witness signing identity/database | Witness-owner custody, outside HSM mounts, with separately retained observer checkpoints |
| Staged collector credential and future bodies | Dedicated finite auditor access, separate observer access and private body-custody storage |

An archive and key held only on this laptop cannot survive loss of the laptop. Off-device custody is an explicit unresolved readiness item until the owner verifies it through an approved channel. The product does not transfer recovery material to a third party automatically. Local permissions and encrypted archives do not establish forensic zeroization.

## Reproduce the working-store backup preparation

Select the source context/namespace explicitly and use the existing saved management profile for metadata. Check `status`, active sessions/calls and the scanner-disabled state before maintenance. Record the source PVC UID, exact server/client image identities, token inventory, roles/generations, policy/exercises and token-PIN reminder basis privately. Verify a known protected key with its existing PIN without printing that PIN.

```sh
./scripts/labctl status
```

Create a new private run directory and a separate identity directory. Do not reuse or overwrite an old archive or recovery key. Generate an age identity through `hsmctl recovery-key`, saving only its public recipient as command output. The [full-platform recovery guide](platform-recovery.html#operator-prepare-private-recovery-material) contains the qualified commands and permission requirements.

Load the pinned helper image on every eligible source node **before** stopping the deployment. The helper uses `imagePullPolicy: Never`; a Docker-only alias is not automatically present in kind. Verify the selected image is available, then take the local-audit format-1 backup with the explicit namespace confirmation:

```sh
python3 scripts/platform-recovery.py backup \
  --context "$HSM_CONTEXT" --namespace hsm-lab --confirm hsm-lab \
  --recipient-file "$RECOVERY_RECIPIENT_FILE" \
  --output "$PLATFORM_ARCHIVE" --receipt "$BACKUP_RECEIPT" \
  --image "$PINNED_SERVER_IMAGE"
```

The wrapper briefly stops the single writer, obtains its exclusive data lock, inventories tokens through the policy gateway and encrypts the engine objects plus consistent management database. It transfers only ciphertext to the laptop and compares the transfer digest. The original replica count and PVC resume. Sessions end; clients reconnect and rediscover handles. Keys, PINs, roles, policy, lockouts and reminder dates are not rotated or reset.

If backup fails while stopped, inspect the named helper and private output before resuming. Preserve the source PVC and any valid ciphertext. Do not bypass the lock, copy live SQLite/WAL files or delete evidence to force success. The helper intentionally retains incomplete state for inspection.

## Isolated recovery acceptance

Use a newly created kind cluster with a **private kubeconfig**, the same compatible image/OS/architecture and a fresh `hsm-recovery-*` namespace/PVC. The source volume is never mounted there. Keep the default Kubernetes context and working management profile unchanged. Supply the fresh archive, independently trusted backup receipt and separately held age identity to the restore helper.

```sh
KUBECONFIG="$RECOVERY_PRIVATE_KUBECONFIG" python3 scripts/platform-recovery.py restore \
  --context "$RECOVERY_CONTEXT" \
  --namespace "$RECOVERY_NAMESPACE" --confirm "$RECOVERY_NAMESPACE" \
  --archive "$PLATFORM_ARCHIVE" --backup-receipt "$BACKUP_RECEIPT" \
  --identity-file "$AGE_IDENTITY_FILE" --administrator "$RECOVERY_ADMINISTRATOR" \
  --credential-output "$TEMPORARY_RECOVERY_CREDENTIAL" \
  --receipt "$RESTORE_RECEIPT" --image "$PINNED_SERVER_IMAGE"
```

Acceptance checks:

1. Ciphertext authentication, manifest/file hashes, schema, token inventory and version checks pass before activation of the new store.
2. A new limited recovery administrator authenticates. The original working administrator credential is rejected **only by the recovered copy**, where archived authority is deliberately invalidated.
3. Initialized token inventory and policy match. A known protected RSA key signs with its existing PIN; public-key fingerprint and restrictive sensitive/non-extractable attributes match the source, with independent verification.
4. The source still accepts its original administrator, uses the original PVC, and retains roles, policy/exercises, PIN-reminder basis and protected-key operation.
5. The source and restored copy remain in local audit mode with scanner/collector activation absent.
6. Delete only the private rehearsal cluster and its temporary access after retaining the encrypted backup and private receipts. Verify the original context afterward.

This proof does not individually exercise every private/secret key when their PINs/selectors are not already available through authorized private test state. It authenticates and restores all engine files and initialized tokens and verifies the declared key operation. No unknown PIN is guessed and no token is reset to expand coverage.

## Proposed activation layout

| Component | Initial proposal | Acceptance before use |
| --- | --- | --- |
| Working HSM | Existing `hsm-lab` deployment/PVC, unpartitioned, exact compatible image | Record current state and final maintenance boundary; no source data replacement |
| Witness | Separate `hsm-witness` namespace, `witness` service, private `witness-data` PVC; HTTPS | Owner retains signing seed/database; fresh genesis, trusted DNS/CA and independently delivered stream/public pin verified |
| HSM witness client | Private writer credential/config mounted read-only; no witness seed/database mount | Only service owner can read it; DNS and witness TLS access tested before binding |
| Collector | Separate host process/private directory outside HSM PVC and checkout | Dedicated expiring auditor plus separate observer credential; continuity, restart, lag, stale/status/storage alerts checked |
| Scanner | Pod loopback `127.0.0.1:8444`, remote binding false; host loopback forwarding only | Valid server/client PKI, exact leaf binding, finite scopes, successful read and negative tests |
| Monitoring | Existing local management/diagnostics plus collector status/metrics | Named owner checks unavailable/stale/lag/storage alerts, reboot/startup ordering and actual notification delivery |

Before admitting normal work, review startup and shutdown dependencies: the witness must be ready before HSM admission, and collector supervision/monitoring must survive an ordinary reboot. The [optional dependency supervisor](supervision-preflight.html) adds an explicit witnessed profile and owned collector/tunnel restart. The initial dependency preparation installed no OS startup task; later owner-authorized working jobs are documented in [operational acceptance](operational-acceptance.html#working-installation-and-server-only-acceptance). The witnessed profile remains unselected for the working lab. Document and verify the chosen service-manager procedure during actual activation.

The source retains its deny-oriented network policy. Staging added a separate additive policy permitting only DNS to the selected cluster DNS pods and TLS to the selected witness pods. An actual source-pod DNS/TLS connection passed. The subsequent [operational acceptance checks](operational-acceptance.html) observed the matching policy shape blocking the measured synthetic IPv4 TCP paths through Service and Pod addresses, including cross-node source/witness placement. Actual policy metadata matches that shape; this remains bounded fixture evidence and does not prove host/node isolation, every protocol or another network environment. Do not change unrelated cluster API services or expose management HTTP/native sockets to obtain scanner access.

For the proposed witness service, use a certificate matching `witness.hsm-witness.svc.cluster.local` (or the actually approved endpoint). A scanner forwarded to `https://127.0.0.1:8444` needs that IP in the server certificate. CA signing keys stay with the issuer, outside both the HSM and scanner. Remote scanner publication remains a separate reviewed change.

## Ordered activation stages — live enrollment remains future work

| Stage | Action | Required gate |
| --- | --- | --- |
| 1 · Owner/custody review | Select local simulated ownership or independently administered hosts; confirm archive/key/witness custody and scanner audience | Preparation evidence accepted; off-device recovery custody and operator responsibilities recorded |
| 2 · Stage dependencies | Witness/PVC, finite collector access, private configuration and draft profile are now staged | Signed genesis, pin/TLS, source connectivity and access verified; bounded synthetic network enforcement and health-event checks also pass; temporary-job/interactive-display acceptance is recorded below; working installation/server-only restart later passed; off-device custody, unattended display and actual macOS login verification remain open |
| 3 · Quiesce source | Schedule downtime, stop clients/metadata writers and the source daemon; retain original configuration/image/PVC | Exclusive data lock; final idle/state snapshot and fresh pre-enrollment backup |
| 4 · Inspect boundary | Run offline `audit-inspect` to a new private plan; review count, through-ID, digest, stream and pin | Exact reviewed legacy boundary; changed history invalidates this plan |
| 5 · Enroll | Run offline `audit-enroll` using that exact plan and explicit confirmation | Original outcomes preserved as historical baseline; new binding verified; no local-only fallback |
| 6 · First witnessed archive | While quiesced, make format-2 platform backup plus separate post-publication journal | Archive publication hash bound in the witness stream; private ciphertext and complete journal retained and independently verified |
| 7 · Start and retain | Start with the original witness configuration, check integrity, recheck the staged collector expiry/access and start custody | Latest observed witness prefix caught up; process/storage/stale/lag failure handling accepted |
| 8 · Enable scanner | Supply reviewed TLS config and machine identity through the dedicated lifecycle | mTLS read succeeds; old/wrong/expired access and forbidden operations fail; actual scope/audience accepted |
| 9 · Admit normal work | Rediscover native sessions/objects and verify existing protected keys/PINs | Preserved source authority/policy/attributes; monitoring ready; actual availability/loss contract accepted |

Use the existing [enrollment](audit-adoption.html), [retention](audit-retention.html) and [scanner](secure-scanner.html) guides for exact commands. Preparation does not execute these stages against the working store. The final enrollment-boundary plan is created only during the actual quiesced maintenance window; an earlier digest becomes stale when audit history changes.

Historical baseline publication does not prove those earlier operations were witnessed before execution. Witnessed intent/completion governs new admitted operations after enrollment.

## Rollback, fencing and recovery boundaries

**Before binding:** failed staging/inspection can leave the original local store and configuration in place. Inspect any maintenance helper and restore only the recorded replica/configuration. Preserve the fresh archive; do not overwrite the source with its recovered rehearsal copy.

**Once enrollment binds the stream:** keep the original witness/configuration and retained source evidence. An acknowledgement failure can leave a resumable bound store. Resume the original reviewed enrollment; do not remove the configuration, reset the stream or restore a local-audit database to bypass continuity. Witness outages deny new critical operations.

**After enrollment:** the pre-activation format-1 archive is historical safety evidence, not a witnessed recovery artifact. Future witnessed disaster recovery needs a compatible format-2 archive, original witness and complete externally retained journal through a fresh head. A missing tail still blocks strict recovery. Async collection is not zero-loss replication.

**Do not rehearse a witnessed full restore against the live witness as a parallel test.** Successful strict recovery extends that stream and fences the older writer. A production-stream recovery is an explicit cutover/incident action, invalidates archived access and needs its own authority/admission review. Independent synthetic/full-stack rehearsals provide the bounded failure evidence; any proposed isolated witness-copy rehearsal needs a separately designed and accepted protocol.

A rollback image preserves software availability only within compatible state. It cannot undo an accepted witness checkpoint, restore a lost recovery key, reconstruct later PIN/key/policy changes from audit metadata or establish physical tamper protection.

## Readiness register

| Gate | Preparation status |
| --- | --- |
| Fresh encrypted working-store snapshot and source continuity | PASS · see the dated preparation receipt |
| Recovery into independent new storage and declared protected-key proof | PASS · see the dated preparation receipt |
| Original context/profile/PVC preserved; rehearsal cleanup | PASS · see the dated preparation receipt |
| Qualified generic enrollment/retention/scanner workflows | Existing named CI and local evidence; not actual source activation |
| Initial ownership and audience | Proposed local rehearsal and loopback scanner; independent remote acceptance outstanding |
| Off-device archive/age/witness recovery custody | Not configured by this preparation; owner action remains |
| Final live enrollment boundary, post-enrollment format-2 archive and body catch-up | Not executed; actual maintenance/activation stage |
| Collector staging | Dedicated finite auditor, private configuration and empty custody directory staged; continuous collection remains off |
| Scanner identities and endpoint | Not issued/enabled by preparation |

Retain dated evidence with its source/image and recovery-point scope. Refresh the backup and re-run necessary acceptance if keys, PINs, policy, authority or compatible versions change before the real maintenance window.


## Recorded preparation outcome

The original preparation run passed encrypted export/digest checks, source PVC/authority/policy/PIN-reminder continuity, isolated restore to a different PVC, fresh recovery login, old-access rejection, protected-key fingerprint/attribute/PIN continuity, source re-verification and private-cluster cleanup. The private custody directory also contains `selection.json`, `backup.json`, `rehearsal-receipt.json` and a concrete `activation-plan.json` with source/image references, proposed components and outstanding owner decisions. The age identity is in a separate private directory; the ignored `.lab/activation-preparation.json` pointer locates the selection without holding secret values.

The first helper attempt did not start because its pinned image alias had not been loaded into kind. No archive or source-key/PIN change occurred in that attempt; the pending helper was removed and the original deployment resumed and verified. The failed setup receipt remains under `outputs/activation-preparation-first-helper-fail.json`. The successful run preloaded the helper image before maintenance. A transient CI-metadata preflight read also failed before source maintenance; it did not alter the lab.

This working-copy rehearsal is local-audit recovery before enrollment. It does not establish a witnessed restore of the production stream, independent off-device custody or operation of every private/secret key. No live activation action was performed.


## Dependency supervision and activation preflight

Use [startup supervision and preflight](supervision-preflight.html) for stage-specific readiness, pinned witness/collector profiles, image checks before maintenance, owned-child recovery and opt-in boot templates. The default local lab is unchanged; configuring supervision does not enroll a store. Metadata reads can advance audit observations, but the preflight changes no keys, PINs, roles, policy or workload state.


## Recorded dependency staging and refreshed recovery

On **November 21, 2026**, the [staging receipt](assets/activation-staging.json) records a separate `hsm-witness` namespace, `witness-data` PVC and ClusterIP TLS service. Witness identity is initialized once inside that PVC; restarting the deployment never overwrites an existing identity. A private CA signs a 30-day server certificate with the service DNS names and loopback IP. The CA signing key stays outside Kubernetes and HSM mounts. The fresh nonce-bound signed head remains **sequence 0**: the working store is not enrolled and no legacy baseline has been published.

Writer access, observer access and collector configuration are saved privately outside the checkout. The writer configuration is also staged as the unmounted `hsm-witness-client-staged` Secret. It is **not** referenced by the source deployment, and `HSM_AUDIT_WITNESS_CONFIG` remains absent. Kubernetes Secrets remain accessible to trusted cluster administrators; staging does not create a separate administrative trust domain.

The collector has its own securely saved **30-day auditor credential**. `hsm-retain check --unbound-source` verifies finite auditor access and the fresh pinned witness without opening/creating a custody database or claiming source-prefix verification. An attempted administrative policy update is denied. The collector custody directory is private and empty: neither `serve` nor `once` has been started. No scanner identity/listener or OS startup task was enabled.

The [refreshed recovery receipt](assets/activation-preparation-refresh.json) verifies a new age-encrypted format-1 archive on the current runtime. All initialized token engine files are authenticated and restored into a different PVC/private-context cluster. Recovery login, archived-access rejection in the recovered copy, protected RSA fingerprint/attributes and existing-PIN signing pass. The recovered cluster and its temporary access are removed afterward. Source authority, policy, original PVC/context and protected-key operation pass again. Other private/secret keys are not individually exercised. The original backup remains retained; the new age recovery identity is saved separately from the new archive.

### Inspect staged readiness without activating

The ignored `.lab/activation-staging.json` contains references to the private selection and draft profile, not credential values. `.lab/activation-preparation.json` points to the latest private backup selection. Read only the path reference into a shell variable:

```sh
ACTIVATION_PROFILE="$(python3 -c 'import json; print(json.load(open(".lab/activation-staging.json"))["profile"])')"
./scripts/labctl preflight --context kind-agent-platform \
  --profile "$ACTIVATION_PROFILE" --stage activation --json
```

Expected: exit **1**, `activation_performed: false`, `deployed_profile: local`, witness sequence **0**, and passing dependency/access/recovery-metadata checks. The saved [preflight receipt](assets/activation-staging-preflight.json) reports two expected blockers: `custody_review` because owner/off-device attestations remain false, and `collector_verified_catchup` because actual journal collection requires future enrollment. The latter is an operations gate, not a missing staging credential. `ready_for_enrollment` remains false. Do not change the attestations merely to obtain a green result.

A private staging-only loopback tunnel currently exposes the witness on `127.0.0.1:18443`. It is recorded in private `tunnel-owner.json`, with private logs. It is not the source supervisor or an OS login agent. After reboot or tunnel exit, inspect the selected witness/PVC and ensure the port is free before running this foreground connection in another terminal:

```sh
kubectl --context kind-agent-platform -n hsm-witness \
  port-forward --address 127.0.0.1 deployment/witness 18443:8443
```

Do not kill a process using the port solely on the basis of an old PID file. The tunnel is only a connection; a fresh signed pinned checkpoint is still required.

To recheck the staged collector, set `COLLECTOR_CONFIG` from the private draft profile's `collector.config` path, then run:

```sh
bin/hsm-retain check --config "$COLLECTOR_CONFIG" --unbound-source
```

Expected: `credentials_valid: true`, `fresh_witness_head: true`, `enrollment_pending: true`, `source_prefix_verified: false`. `check` does not create the collector database or append a witness checkpoint. Credential and TLS expiry must be rechecked near activation; both were provisioned for 30 days and are not rotated automatically.

### Deliberate stopping point

Keep the source in local audit mode. Do not run `audit-enroll`, set its witness environment, select the draft with `configure-supervision`, or start collection as part of this staging procedure. Do not initialize tokens, recover/change existing credentials or change PINs to continue staging. Off-device custody was explicitly left **unconfirmed** by the owner, with a separate personal reminder. This is a blocker, not an implied approval.

Next acceptance requires owner-reviewed off-device archive/key/witness custody, retained working-job/server-only restart evidence, deferred actual macOS login/reboot and unattended notification acceptance, any network acceptance beyond the measured fixture scope, fresh access/TLS checks, and the final quiesced backup/boundary review. Only a separately authorized maintenance window may bind the working store. The post-enrollment format-2 archive, complete journal and operations gate remain future work. Never run a witnessed full restore against the live witness as a parallel rehearsal.


## Operational acceptance follow-up

The [operational guide](operational-acceptance.html) adds read-only health, fixed-category/deduplicated alert attempts, startup/health draft preparation and actual synthetic cross-node deny-flow measurements. Source/witness policy metadata was reviewed against the tested shape. The 21-group private operational rehearsal passed while the working lab remained local, its witness at genesis and its collector off. Startup/health drafts were initially private and uninstalled; the later working installation is documented below. The later [authorized macOS run](operational-acceptance.html#authorized-macos-startup-job-acceptance) verifies temporary host-job execution/removal and owner-confirmed interactive notification display. Working-job installation and a server-only restart later passed; actual macOS login/reboot, unattended delivery and off-device custody remain open. See [current working acceptance](operational-acceptance.html#working-installation-and-server-only-acceptance).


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
