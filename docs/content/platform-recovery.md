Blurb: Back up engine and management state together, recover into fresh Kubernetes storage, and prove both key continuity and rejection of archived access.

<span class="status implemented">IMPLEMENTED · OFFLINE PLATFORM RECOVERY</span>

## Choose the right recovery scope

| Workflow | Contents and activation |
| --- | --- |
| [Token-store backup and restore](recovery.html) | Engine objects, policy and token manifest. Online management workflow; restore replaces engine data while retaining current management identities, audit and retry counters. |
| **Complete platform recovery** | Engine objects plus a consistent SQLite snapshot: identities/roles and credential lifecycle, policy/exercises, audit, lockouts, reminders, progress, partition UID and application configuration. Offline backup; cold restore only into a new directory/PVC. |
| [Recover an administrator](credential-recovery.html) | Existing working data remains in place; trusted host operator replaces one administrator credential. |

A full-platform archive is not accepted by the console's token-store restore form. There is no HTTP endpoint that replaces the platform authority database. Whole-platform recovery requires trusted Kubernetes/PVC administration, which is separate from management administrator, SO, operator and auditor roles.

For the default **local-audit format-1** archive, use the Kubernetes helper below. For an opt-in witnessed store, use the separate [format-2 backup and strict recovery procedure](audit-adoption.html). That procedure requires the original witness and complete independently retained journal, binds ciphertext publication to that journal, and preserves post-snapshot audit evidence. The Kubernetes helper on this page does not orchestrate witnessed recovery.

For the currently recovered local lab, use the [retained host recovery profile](retained-recovery.html). Its `--volume-name` and `--store-marker` options bind a precreated static Retain PV to a host directory and add a startup store guard. The standard fresh-PVC procedure below remains for disposable rehearsals; it does not provide host-backed persistence by itself.

## Recovery contract

Backup stops the selected single-writer deployment, obtains the same exclusive data lock used by the daemon, inventories engine tokens through an isolated policy gateway, and creates a consistent SQLite snapshot using `VACUUM INTO`. Engine objects and that database snapshot are encrypted together with the maintained age library. It resumes the original replica count after ciphertext transfer, digest verification and private receipt saving. Source keys, PINs and management credentials are not rotated. Sessions end; P1 application grants require explicit readmission after maintenance.

Cold restore never overwrites or merges into a live store. It requires a new namespace and target directory. It restores archived keys/attributes, roles, policy, audit, lockouts, reminder dates and progress, then deliberately invalidates all archived management credentials, browser cookies, pending activation tickets, memberships, assignments and application grants. One explicitly selected individual administrator receives a newly saved **24-hour recovery credential**. Other identities keep their roles but remain revoked until an administrator reviews and reissues access. Bootstrap stays revoked and its plaintext file is not copied.

This prevents an old snapshot from silently reviving an old credential. It does not reconstruct activity after the snapshot. Restored policy, PIN state, lockouts and history reflect that point in time; review them before opening access. Only a separate, approved cutover can replace the working deployment. This workflow performs no cutover.

## Prerequisites and custody

- A chosen Linux Kubernetes context, local images loaded on its nodes, and a single-writer standard lab or P1 deployment. Docker Desktop on macOS is supported through Linux containers.
- An onboarded, nonrevoked **individual administrator** in the source snapshot. Complete [onboarding](onboarding.html) before relying on full recovery; a bootstrap-only snapshot is refused.
- Private host directories and enough protected PVC space for temporary SQLite/engine staging and a fresh recovered store.
- An age X25519 recovery identity stored **outside the archive, source PVC and checkout**. Keep an independently trusted backup receipt/hash too. Both need separate off-device custody to survive loss of the laptop.

Age encryption protects confidentiality and ciphertext integrity; anyone with the public recipient can construct a new encrypted archive. The receipt is not a digital signature. Keep its expected digest in a separately trusted location; replacing both an archive and an untrusted companion receipt defeats that check. This describes the default local-audit archive. The opt-in witnessed format-2 path instead requires a matching externally witnessed ciphertext-publication record.

Archive encryption currently uses **X25519**, not PQC/hybrid encryption. Native ML-DSA/ML-KEM support does not change that archive-encryption contract. Source and recovery must use the same supported engine version, database schema, operating system and architecture. Cross-architecture conversion and automatic schema upgrades are not qualified.

## Operator: prepare private recovery material

From the checkout, explicitly select the context and create a new private host directory:

```sh
HSM_CONTEXT=kind-agent-platform
umask 077
mkdir -p -m 700 "$HOME/.config/hsm-lab/platform-recovery"
RECOVERY_DIR="$(mktemp -d "$HOME/.config/hsm-lab/platform-recovery/run.XXXXXX")"
chmod 700 "$RECOVERY_DIR"
make cli
bin/hsmctl recovery-key "$RECOVERY_DIR/identity.key" > "$RECOVERY_DIR/recipient.txt"
chmod 600 "$RECOVERY_DIR/recipient.txt"
```

Expected: a private `identity.key` and a public-recipient file. No private identity is printed. Existing paths are never overwritten. Save an off-device copy of the recovery identity through your approved secret-custody process; the script does not configure a cloud destination or transfer secrets to third parties.

Build/load the tested images if needed:

```sh
./scripts/build-images.sh
kind load docker-image hsm-lab/server:local hsm-lab/client:local --name agent-platform
```

Use the matching kind cluster name if your explicitly selected context differs. Do not change a working deployment's image tag to an incompatible engine/schema just to create a backup.

## Operator: take a full platform backup

Plan a maintenance window. Native sessions will be invalidated; clients must discard handles and reconnect. The confirmation names the exact namespace being stopped:

```sh
python3 scripts/platform-recovery.py backup \
  --context "$HSM_CONTEXT" \
  --namespace hsm-lab --confirm hsm-lab \
  --recipient-file "$RECOVERY_DIR/recipient.txt" \
  --output "$RECOVERY_DIR/platform.age" \
  --receipt "$RECOVERY_DIR/backup.json"
```

Expected: ciphertext and a private metadata receipt are saved with mode `0600`; transfer hashes match; the original PVC is retained and the previous replica count resumes. The snapshot can contain the in-progress intent for its own backup: final completion occurs after the SQLite snapshot. Recovery labels interrupted intents unresolved rather than fabricating completion. Reconcile the private receipt and source audit; an unresolved record is not proof that an operation never executed.

The receipt records the source context/namespace/deployment, PVC UID, image, snapshot identity, audit boundary, token inventory, file hashes, engine/schema/architecture and any partition binding. It contains no PIN, private key value or management credential value.

For a P1 deployment with a different name, add `--deployment hsm-p1-alpha` and its exact namespace/confirmation. Each partition/PVC needs its own archive. This is not a globally atomic snapshot of several partitions or a replication protocol. Start the current partition image once before backup so its preprovisioned application configuration is recorded. Backup never renews grants.

The checker refuses live access to the source data lock, unfinished token activation, unsupported schemas/layouts and pre-existing output files. The wrapper verifies the selected image cache before source scale-down, then performs the required stop/backup/resume sequence. An unverifiable image cache blocks maintenance; no image is pulled automatically. Raw SQLite/WAL copying is not a supported backup method.

## Operator: rehearse cold recovery

Choose an unused namespace beginning `hsm-recovery-`. It will receive a **new PVC**, not the source claim. Use the individual administrator name present in your snapshot (for example `felix-admin` for the configured working lab):

```sh
RECOVERED_NAMESPACE=hsm-recovery-rehearsal
python3 scripts/platform-recovery.py restore \
  --context "$HSM_CONTEXT" \
  --namespace "$RECOVERED_NAMESPACE" --confirm "$RECOVERED_NAMESPACE" \
  --archive "$RECOVERY_DIR/platform.age" \
  --backup-receipt "$RECOVERY_DIR/backup.json" \
  --identity-file "$RECOVERY_DIR/identity.key" \
  --administrator felix-admin \
  --credential-output "$RECOVERY_DIR/recovered-admin.key" \
  --receipt "$RECOVERY_DIR/restored.json"
```

Expected: archive hashes match the separately trusted receipt before namespace creation and again after transfer. The helper authenticates the entire age stream, checks bounded tar entries/file digests, exact schema and SQLite integrity/foreign keys, snapshot audit boundary, token inventory and partition identity before atomic exclusive activation. No provider is started for an invalid schema/archive. Existing target paths are refused, including a path appearing after preflight.

The recovered data lives under `/data/recovered`. Its administrator credential and activation metadata are saved privately on the laptop before the serving deployment starts. Helper copies of the archive, recovery identity and administrator credential are removed by deleting the memory-backed helper pod. Original plaintext credential files, bootstrap file, runtime handles, sockets and generated absolute engine configuration are not copied. Startup regenerates paths for the new location.

For P1, the original partition UID and preprovisioned application names survive; each application receives a separate socket mount. Every archived grant is revoked, no worker PID/lease is restored, and no broad legacy endpoint is created. The working namespace and its saved profile are not modified by this restore.

## Verify login, old-access rejection and state

In a separate terminal, forward only the recovered service:

```sh
kubectl --context "$HSM_CONTEXT" -n "$RECOVERED_NAMESPACE" port-forward --address 127.0.0.1 service/hsm-lab 18086:8080
```

Then use the **new** private credential without reconfiguring the working lab profile:

```sh
bin/hsmctl --url http://127.0.0.1:18086 --token-file "$RECOVERY_DIR/recovered-admin.key" credential status
bin/hsmctl --url http://127.0.0.1:18086 --token-file "$RECOVERY_DIR/recovered-admin.key" tokens
bin/hsmctl --url http://127.0.0.1:18086 --token-file "$RECOVERY_DIR/recovered-admin.key" audit
```

Expected: the selected individual administrator is active with a 24-hour recovery lifetime; token serials match the backup inventory; audit includes the snapshot history and explicit cold-restore/credential-recovery evidence. Rotate this limited recovery credential through the normal [credential lifecycle](credentials.html), saving its replacement before activation. Review archived roles and policy before reissuing access to others.

A pre-backup credential directed to the recovered URL must return HTTP 401. Old cookies and pending activation tickets must also fail. Do not print those values or reactivate the old bootstrap to test them. Use an explicitly selected private credential file with `hsmctl`; avoid shell arguments containing secrets. The automated rehearsal below verifies all these rejection cases with disposable credentials.

Check reminder preferences, original PIN-change timestamps and progress in the recovered console. A recovered token uses its archived PIN state; do not try unknown PINs repeatedly. Retry counters are restored from the snapshot, not reset. New administrator-credential reminder dates reflect the new activation, while token-PIN dates keep their archived basis. Historical dates may already be due.

## Developer: verify the same protected keys

Inventory alone is insufficient. Select keys by stable token serial, object ID and class; never reuse an old session or object handle. Compare attributes and public-key fingerprints against independent records. Sign and verify outside the gateway; confirm a modified message/signature fails. Decrypt pre-backup authenticated ciphertext and reject altered ciphertext. For ML-KEM, decapsulate a pre-backup ciphertext and confirm the resulting protected secret through a MAC; never export it.

For a recovered P1 application, first inspect/regrant reviewed memberships and same-identity assignments through the [membership workflow](partition-membership.html). The recovery administrator also needs a membership before token data operations. Identity/custody lineage is retained; old memberships and assignments are revoked. Then explicitly admit its preprovisioned name using the new administrator credential:

```sh
bin/hsmctl --url http://127.0.0.1:18086 --token-file "$RECOVERY_DIR/recovered-admin.key" request GET /api/v1/applications
printf '%s\n' '{"name":"signer","ttl_seconds":3600}' | bin/hsmctl --url http://127.0.0.1:18086 --token-file "$RECOVERY_DIR/recovered-admin.key" request POST /api/v1/applications -
```

Before admission, native access must fail. After admission, run the normal [developer examples](integration.html) and [PQC examples](pqc.html) against the assigned socket. Neither a management credential nor an archive grants application access by itself. An error after execution can have an uncertain outcome: inspect audit before retrying a mutation.

## Reproducible acceptance rehearsal

```sh
make check
python3 tests/qualify_platform_recovery.py --context "$HSM_CONTEXT"
```

Expected: **15 acceptance groups** across fresh legacy and P1 source/recovery namespaces. The suite verifies source lock exclusion, encrypted export and digest binding, source credential/PVC preservation, new administrator login, old credential/cookie/ticket rejection, six representative key profiles, restrictive attributes, independent RSA/EC/ML-DSA verification, pre-backup AES/HMAC/ML-KEM continuity, tampering rejection, reminder/PIN dates, progress, persistent lockout, audit history, partition UID and explicit application readmission. It deletes only the namespaces it created. The working lab is not used for these destructive exercises.

Evidence is written to ignored `outputs/platform-recovery-qualification.json`; CI uploads it with the other qualification receipts. See [verification](verification.html#complete-platform-recovery). Parameter profiles exercised are RSA-2048, EC P-256, AES-256, HMAC-SHA-256, ML-DSA-65 and ML-KEM-768. This is not a claim that every possible binding, parameter set, workload or external deployment has been qualified for whole-platform recovery.

## Low-level offline CLI

Trusted operators can use the server image directly with private mounted files:

```sh
hsm-server platform-backup --data-dir /data --recipient PUBLIC_AGE_RECIPIENT --output /run/recovery/platform.age
hsm-server platform-restore --archive /run/recovery/platform.age --identity-file /run/recovery/identity.key --target-dir /data/recovered --administrator INDIVIDUAL_ADMIN --credential-output /run/recovery/administrator.key --confirm RESTORE_PLATFORM
```

These commands do not stop a service or arrange PVCs themselves. The backup lock refuses a running daemon. The restore target must not exist, and the credential output must be outside it. Verify the ciphertext digest against an independently trusted receipt before the low-level restore; the Kubernetes wrapper automates that binding. The inventory validator uses a private, temporary policy broker and the established gateway, with no application endpoint or direct-engine fallback.

Format 1 requires the currently compiled schema, engine, OS and architecture. It is bounded to a 256 MiB decrypted archive, a 4 MiB manifest and 20,001 payload files. Unsupported versions, schemas, triggers/views, paths, links, duplicates, missing files and digest mismatches are rejected. No automatic conversion or live-database rollback is attempted.

## Failures, inspection and cleanup

- **Receipt mismatch:** stop; do not replace the expected digest with one obtained from the suspect archive. Reconcile the separately trusted receipt and source.
- **Source lock busy:** use the documented maintenance wrapper, not a raw database copy or a lock bypass.
- **Backup fails after stopping:** the helper and selected deployment may remain stopped so evidence can be inspected. Retain any valid ciphertext, delete only the named helper when safe, then explicitly restore the recorded replica count. Keys and source authority were not replaced.
- **Restore fails:** the new namespace/helper may remain for inspection. Check the private receipt and target state before retrying. Choose fresh output paths; an existing credential is never overwritten. The working namespace is untouched.
- **Interrupted process:** private staging may remain on the protected PVC. Inspect with the service stopped; do not blindly delete directories to make startup succeed. File deletion does not promise forensic zeroization.
- **Lost recovery identity:** the encrypted archive cannot recover it. A backup and key kept only on one laptop do not protect against loss of that laptop.

Keep source deployment/configuration and working credentials until recovery and any later cutover are independently accepted. Stop only your recovered-service port-forward. After retaining required evidence and ending the rehearsal, explicitly delete **only the new recovered namespace**:

```sh
kubectl --context "$HSM_CONTEXT" delete namespace "$RECOVERED_NAMESPACE"
```

This destroys the rehearsal PVC. Keep the protected archive, trusted receipt and separately held recovery identity. No source PVC deletion, key migration or production cutover is part of this workflow.

Implementation references: [SQLite consistent snapshots](https://sqlite.org/lang_vacuum.html#vacuuminto) and the pinned [age v1.3.2 library](https://pkg.go.dev/filippo.io/age@v1.3.2).


## P2 key-policy recovery

P2 archives include the logical-key registry and sign grants with the engine store. Cold recovery retains bindings, fingerprints and retirement while revoking key grants along with other archived authority. The generated deployment retains `HSM_KEY_POLICY=sign-only-v1`; a missing/mismatched setting refuses startup. Reissue credentials, membership, assignment, admission and key grants explicitly. P2 forbids token-only backup/restore; see [the P2 runbook](key-permissions.html).


## Scanner credentials after full recovery

Full-platform restore removes archived dedicated scanner authority, including pending issues and active hashes. The source store's live scanner access is unchanged by rehearsal. The recovered administrator must review and onboard new machine access and deliver current TLS deployment material independently. Current server/client TLS private keys and issuer keys are not added to the platform archive by this feature. See [scanner recovery](secure-scanner.html#rotation-expiry-revocation-and-recovery).


## Working-lab activation preparation

Follow the [working-lab activation plan](activation-plan.html) for fresh encrypted backup custody, isolated recovery acceptance, existing-key/PIN preservation, operator decisions and ordered enrollment/retention/scanner gates. Preparation does not bind the live store or publish an endpoint. A witnessed full restore against the live witness fences its older writer and is not a parallel rehearsal.


## Dependency supervision and activation preflight

Use [startup supervision and preflight](supervision-preflight.html) for stage-specific readiness, pinned witness/collector profiles, image checks before maintenance, owned-child recovery and opt-in boot templates. The default local lab is unchanged; configuring supervision does not enroll a store. Metadata reads can advance audit observations, but the preflight changes no keys, PINs, roles, policy or workload state.


## Off-device recovery custody

Use [the two-drive custody guide](offdevice-custody.html) for the prepared encrypted platform/witness/config payload set, separate existing recovery identity/PIN custody, independently trusted inventory digest, safe byte/decryption checks and copied-media cold-recovery acceptance. Preparation leaves the live source local and does not copy to an unapproved destination or mark custody complete. A pre-enrollment format-1 kit must later be refreshed for the witnessed format-2/journal recovery contract.


## Isolated witness recovery qualification

Use [isolated witness recovery](witness-recovery.html) for authenticated witness-only restore, original signing identity/checkpoint continuity, commit-disabled inspection, measured network denial, disposable-pod restart and exact resource cleanup. It uses a private Kubernetes cluster and never enrolls or restarts the working lab. Local same-host testing does not confirm off-device custody or recovery of the separately encrypted TLS/service configuration.


## Original TLS and service configuration recovery

Use [the original TLS/service recovery profile](tls-config-recovery.html) to restore the original CA/leaf identity, service credentials and unselected activation draft into private disposable storage. It verifies original trust, exact byte preservation, explicit fixture-only relocation, credential lifecycle rejection and restart/cleanup. This does not enroll the working source, start its collector or confirm unavailable off-device custody.


## P1 partitioned witnessed recovery

The [P1 witnessed recovery profile](p1-witness-recovery.html) covers one immutable partition/application set per original stream, explicit restore/resume ID+UID confirmation, archived-authority revocation and fresh owner-bound native admission. Qualification uses synthetic private Kubernetes stores and never enrolls or restores the working lab. P2 logical-key recovery, independent remote/off-device custody and production promotion remain gated.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
