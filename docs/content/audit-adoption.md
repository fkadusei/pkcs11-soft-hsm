Blurb: Preserve existing lab state while enrolling historical audit evidence and recovering a witnessed platform.

<span class="status implemented">IMPLEMENTED AND TESTED · UNPARTITIONED REHEARSAL</span>

## Acceptance contract

Existing-store enrollment is an explicit offline operation against an exclusively locked store. Inspection records the exact legacy audit boundary and digest. Enrollment requires that reviewed boundary and a fresh, independently pinned witness stream. Historical events are imported as baseline records and remain labelled unwitnessed at their original execution time. Keys, token PINs, identities, roles, policy, lockouts and reminders are preserved. Interrupted enrollment retains its binding and resumes against the same witness, without local-only fallback.

Witnessed platform recovery requires an authenticated encrypted archive, the original external witness configuration and a complete independently retained journal extending the archive checkpoint to a fresh witness head. Missing history, forks, stale evidence and wrong pins reject before live activation. Archived application and management access is invalidated, a selected administrator receives newly saved private access, and the first new recovery record fences an older store through the witness chain. Partial recovery must retain durable staged evidence and support explicit resumption.

Development and qualification use synthetic keys and disposable storage. The working lab stays on local audit mode until an explicit, separately accepted enrollment. Installing this release does not bind its store to a witness. Host administrators remain trusted. Local witness ownership is simulated, and physical tamper protection remains a hardware assurance.

## Scope and prerequisites

This guide describes the **unpartitioned access model**. The separate [P1 profile](p1-witness-recovery.html) adds version-2 partition-bound enrollment and full recovery. The [P2 sign-only profile](p2-witness-recovery.html) adds version-3 reviewed mode binding and a separate 14-group local rehearsal. Existing local-audit P1/P2 backup and recovery retain their existing procedures. Use the [witness guide](witnessed-audit.html) to provision a separate witness, deliver its public pin independently and keep writer/observer credentials private.

Stop the HSM service before each offline operation. The data lock rejects a second daemon or competing recovery. Keep a recoverable encrypted pre-enrollment backup and its recovery key outside the source store. Never delete audit rows to satisfy the fresh-store check or reinitialize token storage.

The examples run inside the service's controlled Linux environment, with existing data mounted at `/data`, private writer configuration at `/run/witness/config.json` and independent custody storage at `/custody`. Choose your actual paths. Private credential and metadata outputs refuse overwrites.

## Inspect and enroll existing history

Inspection computes the exact legacy audit count, through-ID and digest without changing event outcomes. It also checks the independently pinned witness is fresh. Review the saved plan before enrollment.

```sh
hsm-server audit-inspect --data-dir /data \
  --witness-config /run/witness/config.json \
  --output /custody/enrollment-plan.json
hsm-server audit-enroll --data-dir /data \
  --witness-config /run/witness/config.json \
  --plan-file /custody/enrollment-plan.json \
  --output /custody/enrollment-receipt.json \
  --confirm ENROLL_WITNESSED_AUDIT
```

If history changes after inspection, enrollment rejects the stale plan. Run inspection again to a new file and review the new boundary. The transaction adds the witness binding and baseline journal together. Imported events have `kind: baseline`. Their original actor, time, status, execution classification and outcome remain intact. Baseline publication today does not establish that those historical operations were witnessed before execution.

If acknowledgement fails, retain the store, original witness and plan. Repeat enrollment with that original plan and a new receipt output. The already-bound stream is resumed. Local-only startup cannot bypass a partial enrollment. Configure the daemon with the same private `HSM_AUDIT_WITNESS_CONFIG` before restarting it.

The independent verifier reports `legacy_baseline_records` and an explicit historical-assurance label. Retain an observer checkpoint outside both systems, then follow the [independent verification procedure](witnessed-audit.html#developer-integration-and-verification).

## Back up a witnessed platform

A witnessed archive uses platform format 2 and records the original stream, public pin and snapshot checkpoint. The service must be stopped. The public age recipient is supplied separately from its private recovery identity.

```sh
hsm-server platform-backup --data-dir /data \
  --recipient "$AGE_RECIPIENT" --output /custody/platform.age \
  --witness-config /run/witness/config.json \
  --journal-output /custody/latest-audit.jsonl
```

Archive publication adds a completion after the archive's snapshot boundary. That witnessed completion binds the actual ciphertext hash and archive identifier. Recovery requires the matching publication record, so encryption alone cannot authorize a substituted or re-encrypted archive. The command therefore saves a separate complete metadata journal after publication. It is private evidence, with no PINs or secret-key material. The journal is essential recovery data. Keep it outside the HSM store and verify it against the independently pinned witness.

If the source later resumes operations, the witness advances. Recovery requires a complete externally retained journal reaching that newer head. Save and verify fresh journal custody as part of your operational procedure. The companion [continuous collector](audit-retention.html) adds bounded asynchronous event-body retention and health monitoring. A witness retaining hashes cannot reconstruct missing event bodies; a tail lost before collection still blocks strict recovery.

To export the current journal while the service is stopped, use a new private output.

```sh
hsm-server audit-export --data-dir /data \
  --witness-config /run/witness/config.json \
  --output /custody/newer-audit.jsonl
```

If archive publication succeeded but journal export failed, preserve both the source and archive. Inspect the outcome and repeat metadata export to a new file. Do not blindly repeat backup or discard the witness binding.

## Recover into fresh storage

Keep the original witness running with its retained signing identity and checkpoint database. Supply the authenticated archive, its separately held recovery identity, the original private witness configuration and the complete external journal. The selected individual administrator is explicitly authorized by the trusted recovery operator.

```sh
hsm-server platform-restore --archive /custody/platform.age \
  --identity-file /custody/recovery.key \
  --target-dir /recovered/instance --administrator ADMINISTRATOR \
  --credential-output /custody/recovered-admin.key \
  --witness-config /run/witness/config.json \
  --audit-journal /custody/latest-audit.jsonl \
  --confirm RESTORE_PLATFORM
```

Preparation authenticates the entire archive, validates schema and token inventory, and verifies journal continuity from the archive checkpoint through a fresh witness head. Missing, modified, truncated, forked or stale evidence fails before a target or replacement credential is published. There is no audit-gap override.

The recovered engine objects, PIN state, policy, lockouts and reminders come from the authenticated backup point. Later key, PIN or policy changes cannot be reconstructed from audit metadata. Review the recovery point and policy before giving applications access. All archived management credentials, sessions and pending credential issues are invalidated. Only newly saved and activated access for the selected administrator is returned.

The recovered history extends the original witness stream. Its first new recovery record prevents an older store from appending a competing branch. An older process may have performed an already-admitted operation whose result is uncertain. Recovery does not turn that uncertainty into evidence of failure or exactly-once execution.

## Resume a pending recovery

After preparation, a recovery target is retained durably with a pending marker. Normal service startup rejects it. Network or acknowledgement failures cannot delete the only copy of a partially acknowledged recovery journal.

```sh
hsm-server platform-restore-resume --target-dir /recovered/instance \
  --witness-config /run/witness/config.json \
  --credential-output /custody/recovered-admin.key \
  --confirm RESUME_WITNESSED_RECOVERY
```

Resumption validates the prepared engine files, journal and original witness binding. Saved credentials and activation tickets must belong to this staged store. Their activation is idempotent. A partial, expired or superseded output requires inspection and an explicitly chosen new output path. Existing files are never overwritten.

The pending marker is cleared only after recovery completion is witnessed and a private recovery receipt is durable. Start the daemon on the recovered directory with its original witness configuration, verify new login and a protected-key operation, independently verify the extended journal, then review application admission. Keep the source and recovery evidence until acceptance is complete.

## Qualification and remaining boundaries

Use synthetic credentials and disposable namespaces/PVCs for the adoption rehearsal. The ordinary application container still receives only the gateway socket. A qualification-only inspector represents the trusted host operator. The rehearsal checks existing-key operation before enrollment and after encrypted recovery, metadata preservation, historical baseline labels, witness outages and recovery, archived access invalidation and older-store fencing.

Local witness ownership remains simulated because the same laptop/cluster administrator controls both sides. The companion collector has its own qualification register. Independent remote custody, synchronous/zero-loss retention, gapped-disaster recovery, witness key rotation and production resource budgets require separate evidence. P2 recovery has a [distinct bounded local profile](p2-witness-recovery.html). The working lab is not enrolled merely because this guide or code is installed.

## Reproduce and verify the rehearsal

Build the separate images and create the private-context cluster using the [fresh-store rehearsal procedure](witnessed-audit.html#run-the-disposable-kubernetes-rehearsal). Before its cluster cleanup, run:

```sh
KUBECONFIG="$AUDIT_PRIVATE/kubeconfig" python3 tests/qualify_audit.py \
  --context "kind-$AUDIT_CLUSTER" --hsm-image hsm-lab/server:audit \
  --client-image hsm-lab/client:audit --witness-image hsm-lab/witness:audit \
  --adoption-recovery --output outputs/audit-adoption-qualification.json
```

Expected: **14 passing acceptance groups**, including enrollment with existing-key continuity, explicit historical-baseline assurance, the original outage/restart/observer checks, full-platform cold recovery, rejection of archived administrator access and fencing of the older store. Retain the PASS or FAIL receipt and delete only the cluster created by that procedure. CI runs both the ten-group fresh-store suite and this fourteen-group suite.

The [local ARM64 receipt](assets/audit-adoption-qualification.json) records 65 imported baseline records, independent verification through sequence 669, selected source fingerprints, image identities and successful namespace cleanup. Its pre-commit base and dirty-tree status are explicit. Go race tests additionally cover stale enrollment plans, lost acknowledgements, pending-recovery resumption, modified/stale/missing journals, re-encrypted archive substitution, recovery-plan changes, and unchanged identities, policy, lockouts and reminder tables during enrollment. Each receipt establishes only its declared source and environment scope.


## Working-lab activation preparation

Follow the [working-lab activation plan](activation-plan.html) for fresh encrypted backup custody, isolated recovery acceptance, existing-key/PIN preservation, operator decisions and ordered enrollment/retention/scanner gates. Preparation does not bind the live store or publish an endpoint. A witnessed full restore against the live witness fences its older writer and is not a parallel rehearsal.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
