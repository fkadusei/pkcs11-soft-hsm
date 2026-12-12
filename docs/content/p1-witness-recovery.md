Blurb: Enroll and recover one P1 partition per witnessed stream while preserving its immutable identity and requiring fresh membership and native admission.

<span class="status implemented">IMPLEMENTED AND LOCALLY TESTED · P1 SCOPE</span>

## Supported contract

This profile combines **P1 partitions** with witnessed enrollment and format-2 full-platform cold recovery. Each archive contains exactly one partition; each partition uses its own witness signing identity/stream and complete retained journal. The original friendly partition ID, immutable random UID and ordered preprovisioned application set must survive recovery. This is not a merge into another realm, central directory recovery, multi-partition atomic snapshot or live migration.

P2 sign-only key-policy stores use the [separate version-3 witnessed profile](p2-witness-recovery.html). This version-2 P1 procedure still rejects an incomplete or unbound P2 schema. Local-only format-1 partition recovery keeps its existing procedure. The working lab stays in local audit mode with its keys/PINs, source/witness services and unselected activation profile intact. All qualification keys, PINs, stores and witnesses are synthetic and disposable.

## Review and enroll a partition

Quiesce and exclusively lock the selected source store using an owned offline helper, as in [audit adoption](audit-adoption.html). Retain source storage and original private witness configuration. Use a fresh, independently pinned stream for each realm:

```sh
hsm-server audit-inspect --data-dir "$STOPPED_PARTITION_DATA" \
  --witness-config "$ORIGINAL_WRITER_CONFIG" --output "$PRIVATE_PLAN"
hsm-server audit-enroll --data-dir "$STOPPED_PARTITION_DATA" \
  --witness-config "$ORIGINAL_WRITER_CONFIG" --plan-file "$PRIVATE_PLAN" \
  --output "$PRIVATE_ENROLLMENT_RECEIPT" --confirm ENROLL_WITNESSED_AUDIT
```

P1 plans use **version 2**, adding `partition`, `partition_uid` and `applications` to the reviewed legacy audit boundary/digest and witness identity. Unpartitioned plans remain version 1. Changing the partition scope after inspection rejects enrollment, including a same-name realm with a different UID. Incomplete or incompatible P1 schemas reject before any witness binding. Interrupted binding resumes only against the original plan and stream; it cannot downgrade to local auditing.

Enrollment preserves engine objects, PINs, authority metadata and historical actor/outcome data. It imports old events as `baseline`, not retroactively witnessed execution. A newly witnessed `platform:partition-bind:UID` completion binds the realm/application set; a legacy baseline event with a matching name cannot substitute for it. An enrolled partition must retain its original `HSM_PARTITION`, application configuration and witness configuration at startup. Changing its application set requires a separately qualified migration workflow.

Source maintenance/restart invalidates native application leases. Re-admit the original authorized owner/application explicitly after source restart; enrollment does not create a broad native endpoint or bypass membership.

## Quiesced witnessed backup and journal custody

Run against the stopped, exclusively locked partition store:

```sh
hsm-server platform-backup --data-dir "$STOPPED_PARTITION_DATA" \
  --recipient "$PUBLIC_AGE_RECIPIENT" --output "$NEW_ENCRYPTED_ARCHIVE" \
  --witness-config "$ORIGINAL_WRITER_CONFIG" --journal-output "$PRIVATE_BACKUP_JOURNAL"
```

The authenticated format-2 manifest includes partition ID/UID/application configuration, engine/token inventory, schema identity and snapshot witness boundary. The original stream must contain the matching ciphertext-publication record. Retain complete event bodies outside the source: witness hashes alone cannot reconstruct a journal. Later source operations require a fresh complete export through the current witness head before recovery; the journal emitted at backup is not automatically current forever.

The backup/restore point preserves keys, token PIN state, policy, lockouts, reminders and authority metadata **at that snapshot**. Later key/PIN/policy changes cannot be reconstructed from audit metadata. Review the intended recovery point and current external authorization before admitting applications. This profile does not establish zero-loss replication or an RPO/RTO SLA.

## Confirm the original realm during cold recovery

Use a new private directory/PVC, the original witness and independently trusted archive/journal selection. Supply both confirmations:

```sh
hsm-server platform-restore --archive "$ENCRYPTED_ARCHIVE" \
  --identity-file "$SEPARATE_AGE_IDENTITY" --target-dir "$NEW_EMPTY_TARGET" \
  --administrator "$EXISTING_SNAPSHOT_ADMIN" --credential-output "$NEW_PRIVATE_ADMIN_FILE" \
  --witness-config "$ORIGINAL_WRITER_CONFIG" --audit-journal "$COMPLETE_LATEST_JOURNAL" \
  --partition "$REVIEWED_PARTITION_ID" --partition-uid "$REVIEWED_PARTITION_UID" \
  --confirm RESTORE_PLATFORM
```

The target must not exist; an existing realm, even an empty directory, is never replaced. ID/UID are checked against the authenticated manifest and bound database before publishing a target or replacement access. Matching friendly names alone are insufficient. Wrong/missing confirmations, wrong witness, missing/stale/changed journal, corrupt archives and incompatible state reject. Every restored binding must match its signed realm marker and original application list. The separate [P2 witnessed profile](p2-witness-recovery.html) adds a reviewed sign-only mode binding and per-key grant revocation; this P1 receipt does not cover it.

This deliberately extends the selected witness stream and **fences its older source writer**. Only run against an exclusively quiesced synthetic or deliberately approved recovery source. Never perform a parallel full restore against the live working witness as a casual test. This qualification uses fresh disposable streams and does not enroll or fence the working lab.

## Resume interrupted recovery

A partially acknowledged recovery retains its pending directory and rejects normal startup. Preserve it and use its original realm and witness:

```sh
hsm-server platform-restore-resume --target-dir "$PENDING_PRIVATE_TARGET" \
  --credential-output "$NEW_PRIVATE_ADMIN_FILE" --witness-config "$ORIGINAL_WRITER_CONFIG" \
  --partition "$REVIEWED_PARTITION_ID" --partition-uid "$REVIEWED_PARTITION_UID" \
  --confirm RESUME_WITNESSED_RECOVERY
```

Missing/changed realm confirmations, changed prepared metadata/engine files or a different stream cannot resume it. Successful completion requires a durable recovery receipt and witnessed access/completion before removing the pending marker. Interrupted operations can have uncertain outcomes; this is not an exactly-once execution claim.

## Fresh authority and application admission

Recovery invalidates archived management credentials, cookies, pending credential issues, application grants and lease bindings. It revokes memberships/assignments with new generations. Immutable partition identity, identity incarnations and endpoint custody tombstones remain, so recovery is not a way to take ownership of another identity's endpoint.

Only the selected individual snapshot administrator receives newly saved finite recovery access. That access is **not automatic partition membership**. The administrator can explicitly restore their membership for approved operations, recover/activate fresh credentials for the original application owner, renew that owner's membership and assignment, then register the preprovisioned application. Archived operator access cannot be reused, and assigning an existing endpoint to a different identity must reject. Keep recovered credentials outside the data directory and out of chat, command arguments and source control.

Start the recovered daemon with the original partition ID/application set and original witness config. Native clients receive only their issued application socket, with no engine library or token-store mount. Register fresh admission after control-plane restart; no native lease/session survives by implication. Wrong partition configuration, cross-realm credentials, foreign token/object identifiers and foreign PIN knowledge must not select another store.

The management REST API remains management/observation; this adds no new general signing/encryption REST endpoint. The existing `scripts/platform-recovery.py` convenience wrapper still has its separately qualified local-only contract; the witnessed commands and the dedicated qualifier here handle this profile.

## Run the disposable Kubernetes qualification

From a trusted checkout with reviewed server/client/witness images, Go, Docker, kind, kubectl, OpenSSL and Python 3.11+:

```sh
python3 tests/qualify_p1_witness_recovery.py \
  --hsm-image hsm-lab/server:p1-witness-qualification \
  --client-image hsm-lab/client:local --witness-image hsm-lab/witness:recovery-qualification \
  --working-context kind-agent-platform --working-staging "$PWD/.lab/activation-staging.json" \
  --output outputs/p1-witness-recovery-qualification.json
```

The local server tag above is a dedicated build of this source; build it with the pinned `SOFTHSM_SHA256` in `deploy/versions.env`, never overwrite the working/retained-backup tags. CI supplies its freshly built `server:local`, `client:local` and `witness:local` and omits working-continuity flags. The qualifier creates its own kind cluster/private kubeconfig and new source, witness, custody and recovery PVCs. Explicit token-disabled service accounts avoid namespace-controller readiness races. Only these owned resources are stopped, enrolled, fenced or removed.

Read-only working-continuity checks are optional and require both explicit flags. They compare source/witness PVC/deployment/pods, token/authority/policy/partition/fault/PIN-reminder metadata, original signed genesis and staging profile before/after. Normal metadata reads may advance legacy audit observations. No real archive, PIN, key or credential is loaded into the fixture or sent to CI.

Representative runtime continuity uses RSA-2048, P-256 ECDSA, AES-256-GCM, SHA-256 HMAC, ML-DSA-65 and ML-KEM-768 through the gateway, with independent verification and protected attributes. These are bounded profiles, not all parameter sets or standard conformance. Additional Go cases cover wrong scope, missing/stale evidence, outages, interrupted resume and refusal of a partial or unbound P2 schema.

Retain the sanitized PASS/FAIL receipt, selected source fingerprints, image IDs, cleanup/default-context outcomes and any unresolved diagnostics. Local ownership shares host/cluster trust and does not qualify independent remote operation, hardware assurances or off-device custody. The [separate P2 witnessed receipt](p2-witness-recovery.html) covers only its named sign-only profile. The drive-copy/unlock/cold-recovery test remains deferred.


## Recorded qualification and limits

The [local ARM64 receipt](assets/p1-witness-recovery-qualification.json) records **seven passing acceptance groups** covering both synthetic realms and six representative algorithm profiles. Both stores were enrolled, backed up, cold-restored and restarted with preserved immutable IDs/UIDs, application configuration, protected-key fingerprints/attributes, existing fixture PINs and persistent lockout. Foreign realm credentials/token/object selectors remained denied before and after recovery. Missing/wrong realm confirmations, witness mismatch, stale/missing journal and witness outage failed before access publication. Fresh owner-bound credentials, membership, assignment and application admission were required; endpoint custody could not be reassigned to the recovering administrator. Obsolete synthetic sources were fenced and journals passed independent pinned verification.

The working source/witness continuity, original default context, private cluster/PVC cleanup and temporary-file removal checks passed. Working keys/PINs and local audit mode were preserved, and off-device custody/enrollment remain false. Source fingerprints and actual image IDs define the local pre-commit scope. CI repeats the profile with synthetic data on AMD64 and retains its own exact-commit artifact. This is not an exhaustive parameter-set, sustained-load, independently administered or production promotion result.


## Authenticated readiness after the outage exercise

The qualifier now reads a fresh signed checkpoint from the **restoring pod**, using its original private witness configuration, after restarting each synthetic witness. A ready pod or open TCP port does not prove that the restoring caller's DNS, network-policy and verified TLS path has converged. Only this read is retried within a bounded deadline; the recovery mutation runs once. Failed readiness stops before restore, and neither trust nor credentials are weakened.

The first LMS/XMSS CI run stopped at the existing P1 post-outage restore. A disposable local reproduction retained the static error label `witness unavailable or transport verification failed`; raw private command output stays suppressed. The retained failure receipts and the corrected qualification distinguish this fixture transport gate from signing-state recovery. This does not authorize working-lab enrollment, witness resurrection or a production cutover.


The [corrected seven-group local receipt](assets/stateful-p1-regression.json) passed with frozen source, both authenticated readiness checks, preserved realm isolation and owned-cluster cleanup. The [first CI failure](assets/stateful-ci-p1-first-failure.json) and [secret-free local transport diagnosis](assets/stateful-p1-transport-failure.json) remain available. The earlier rehearsal that changed source mid-run remains a failed local receipt; it is not substituted for this result.
