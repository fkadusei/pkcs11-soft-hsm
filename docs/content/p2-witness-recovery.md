Blurb: Recover a sign-only P2 partition against its original witness while revoking archived access and key grants.

## Profile and boundary

This is a separately qualified **P2 sign-only-v1 + P1 partition + witnessed-audit-v1** profile for RSA-2048/SHA-256 PKCS#1 and ML-DSA-65. It applies to one immutable partition/application set and one original witnessed stream. The working lab remains in local audit mode. LMS/XMSS signing, P2 plus stateful-key mode, shared writers, replicated failover and independent remote custody are outside this profile.

P2 enrollment requires an existing fresh-store `HSM_KEY_POLICY=sign-only-v1` partition. An explicit offline review yields a **version-3 enrollment plan** with the partition ID, immutable UID, application set and key-policy mode. The separate witnessed `platform:key-policy-bind:UID` completion proves that exact mode after the existing partition binding. A partial P2 schema, missing mode or P1-only plan cannot authorize combined startup. A P2 service must keep its original `HSM_PARTITION`, `HSM_APPLICATIONS`, `HSM_KEY_POLICY` and `HSM_AUDIT_WITNESS_CONFIG`; omitting either bound mode fails startup.

## Run the disposable qualification

Build dedicated tags from this checkout without replacing the working `:local` images, then run the private-cluster wrapper:

```sh
. deploy/versions.env
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target hsm -t hsm-lab/server:p2-witnessed .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target client -t hsm-lab/client:p2-witnessed .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target witness -t hsm-lab/witness:p2-witnessed .
python3 tests/qualify_p2_witness_recovery.py --output outputs/p2-witnessed-qualification.json
```

The wrapper creates its own random kind cluster, private kubeconfig, synthetic credentials, token PINs, keys and PVCs. It does not accept a working context, archive, witness identity or PIN file. Use a new output path each run. Expected: a passing receipt with `owned_cluster_cleaned`, `default_context_preserved` and `sources_unchanged_during_run` all true. The [local 14-group receipt](assets/p2-witnessed-recovery-qualification.json) records source/image identities and the named checks; CI reruns the same profile on AMD64 for the published commit.

## Review, bind and back up

On a separately reviewed disposable deployment, stop the source and clients and hold its exclusive data lock. Inspect the original witness's signed genesis, TLS trust, stream and public pin. Then run:

```sh
hsm-server audit-inspect --data-dir "$STOPPED_P2_DATA" \
  --witness-config "$ORIGINAL_WRITER_CONFIG" --output "$NEW_PRIVATE_PLAN"
hsm-server audit-enroll --data-dir "$STOPPED_P2_DATA" \
  --witness-config "$ORIGINAL_WRITER_CONFIG" --plan-file "$NEW_PRIVATE_PLAN" \
  --output "$NEW_PRIVATE_ENROLLMENT_RECEIPT" --confirm ENROLL_WITNESSED_AUDIT
```

Review version **3**, `key_policy: sign-only-v1`, original ID/UID/application list and legacy-history digest before the second command. A change after inspection invalidates the plan. Legacy audit events remain labelled baseline; they are not retroactively witnessed executions. Restart with the exact bound mode and register the original application again; a pod restart does not preserve native admission.

Make a quiesced, age-encrypted format-2 archive and retain the separate complete journal. The original stream must attest the ciphertext publication:

```sh
hsm-server platform-backup --data-dir "$STOPPED_P2_DATA" \
  --recipient "$PUBLIC_AGE_RECIPIENT" --output "$NEW_ENCRYPTED_ARCHIVE" \
  --witness-config "$ORIGINAL_WRITER_CONFIG" --journal-output "$PRIVATE_BACKUP_JOURNAL"
```

Signing after the snapshot can be retained in the independently verified journal. Later P2 key **creation or retirement** is different: an older archive cannot reconstruct that changed registry or engine object set, so this profile rejects recovery until a new matching encrypted snapshot is taken. Later grant changes need no replay because every archived key grant is revoked during restore and must be explicitly reissued. Other post-snapshot key/PIN/identity changes retain the general snapshot recovery-point limits; review the chosen archive date before cutover.

## Restore and re-admit deliberately

Use new storage, the original surviving witness, its pinned TLS trust/public key and a complete independently retained journal through the fresh signed head. Confirm the original partition ID and UID:

```sh
hsm-server platform-restore --archive "$ENCRYPTED_ARCHIVE" \
  --identity-file "$SEPARATE_AGE_IDENTITY" --audit-journal "$COMPLETE_CURRENT_JOURNAL" \
  --target-dir "$NEW_EMPTY_TARGET" --administrator "$SNAPSHOT_ADMIN" \
  --credential-output "$NEW_PRIVATE_ADMIN_FILE" \
  --witness-config "$ORIGINAL_WRITER_CONFIG" \
  --partition "$REVIEWED_PARTITION_ID" --partition-uid "$REVIEWED_PARTITION_UID" \
  --confirm RESTORE_PLATFORM
```

Wrong/missing realm confirmation, witness mismatch, stale/missing journal and corrupt ciphertext fail before target or credential publication. Recovery imports per-key audit attribution and grant epochs from the verified signed records and rejects any key ID absent from the authenticated snapshot. The old source writer is fenced when the recovery extends the original stream. Do not run this against a live source as a parallel rehearsal.

The recovered registry keeps logical IDs, object selectors, fingerprints and retirement state. Archived management credentials, memberships, assignments, native admission and **all key-sign grants** are revoked. Save and activate the new administrator credential, restore that administrator's membership, recover the original owner's individual credential, renew the owner's membership and original application assignment, register a fresh application worker and explicitly regrant only the selected RSA/ML-DSA signing keys. [P2 key operations](key-permissions.html#provision-and-grant-a-signing-key) supply the API/CLI examples. The restored token user PIN remains the original snapshot PIN. Verify both signatures independently, and check that an unrelated key remains hidden.

## Evidence and limits

The [local receipt](assets/p2-witnessed-recovery-qualification.json) covers real RSA/ML-DSA operations, source restart, reviewed version-3 mode binding, post-snapshot signing, grant changes, encrypted backup, complete-journal verification, wrong UID/stale journal/corrupt archive rejection, original-writer fencing and fresh-owner regrant. Go tests add wrong witness, unknown key attribution, unreviewed startup refusal and rejection of post-snapshot key creation/retirement. A [read-only working-lab status receipt](assets/p2-witnessed-working-preservation.json) confirms the original local audit mode and PVC, while the [browser receipt](assets/p2-witnessed-browser.json) records navigation, search and responsive checks. These tests use synthetic same-host Kubernetes isolation. Off-device custody, independent remote witness administration, target-environment load, actual working-lab enrollment and FIPS validation remain separate gates.
