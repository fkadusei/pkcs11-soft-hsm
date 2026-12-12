Blurb: Continuously retain independently verified event bodies, monitor custody health, and recover after loss of the source journal.

<span class="status implemented">IMPLEMENTED AND TESTED · BOUNDED ASYNCHRONOUS CUSTODY</span>

## Contract and trust boundary

`hsm-retain` is a separate, read-only collector. It receives an individual management **auditor** credential and the independent witness owner's **observer** configuration. It receives no token PIN, HSM engine, gateway socket, token-store mount, witness writer credential or signing key. Keep its dedicated custody directory outside the HSM store and on separately administered storage when independence is required.

The collector queries a fresh signed witness head, copies bounded journal pages through that fixed boundary, validates every sequence/hash link, and commits event bodies and their checkpoint in one full-sync SQLite transaction. Active writers can advance while that verified prefix is copied. A later fresh head measures remaining lag. Failed or partial batches preserve the previously committed prefix. Restart verifies retained bodies and their pinned checkpoint before collecting again. Changing the witness stream or public pin is rejected.

**Copying is asynchronous.** The default polling interval is five seconds. Neither that interval nor a healthy observation guarantees zero data loss. If the source is lost before its latest witnessed event bodies reach custody, strict [witnessed platform recovery](audit-adoption.html) rejects the missing tail. A witness stores hashes and cannot reconstruct those bodies. Collector failure does not change the HSM's existing witness-admission policy. Stop critical writers and investigate when custody is unhealthy.

The local rehearsal shares the laptop/cluster administrator trust boundary and models separate ownership. It cannot protect against loss or compromise of that entire laptop. Independent remote acceptance, synchronous event-body custody, segmented archival/pruning and production capacity remain separate gates. The [separate P2 recovery profile](p2-witness-recovery.html) has bounded local evidence. The working lab keeps local audit mode until explicit adoption.

## Prepare access and private configuration

Use an already enrolled unpartitioned store and the original independently pinned witness. Complete [audit enrollment](audit-adoption.html) first in disposable state. Do not enroll or change the working lab merely to try this command. Build the tools from the checkout:

```sh
make cli audit-tools retention-tools
```

An authorized administrator provisions a dedicated auditor using the [credential lifecycle](credentials.html). Select its own private output, finite lifetime and explicit URL:

```sh
bin/hsmctl --url "$HSM_URL" --token-file "$ADMIN_CREDENTIAL_FILE" \
  credential onboard --name journal-collector --role auditor --ttl 720h \
  --output "$COLLECTOR_CREDENTIAL_FILE"
```

Deliver that credential privately to the collector owner. Deliver a separate witness observer configuration and public pin through the witness owner's authenticated channel. Keep the observer credential, configuration and source credential mode `0600`, with their parent directories mode `0700`. They remain separate from encrypted platform archives and from the dedicated journal database directory. No secret value belongs in shell arguments, logs, documentation or URLs.

Save the following as a private collector configuration. Replace the file references with absolute paths owned by the collector operator. The loopback URL assumes an existing authenticated local port-forward on the collector host. Remote access requires verified HTTPS or a separately managed authenticated tunnel; this feature does not publish or qualify an external management server.

```json
{
  "source_url": "http://127.0.0.1:8084",
  "credential_file": "/private/collector-config/source-auditor.key",
  "ca_file": "",
  "witness_config": "/private/collector-config/observer.json",
  "allow_loopback_http": true,
  "interval_seconds": 5,
  "stale_seconds": 30,
  "max_lag_records": 128,
  "max_bytes": 268435456
}
```

For a verified HTTPS source, use its intended origin, set `allow_loopback_http` false, and supply a trusted `ca_file` when system roots are insufficient. Redirects, credential-bearing URLs, non-loopback HTTP and unverified certificates are rejected. Witness transport and the separately delivered public pin are checked independently. Only explicit literal-loopback HTTP is allowed for rehearsal.

Choose an absolute `CUSTODY_DIR` containing only the collector's database/lock files. Existing source data, credentials and exports cause startup refusal. `max_bytes` limits the committed SQLite database, between 256 KiB and 1 GiB. Allow additional filesystem space for SQLite rollback staging, configuration and exported evidence. The budget does not reserve physical disk space.

## Start, stop and inspect

A single cycle returns status JSON and exits nonzero when collection fails or configured health budgets are exceeded:

```sh
bin/hsm-retain once --config "$COLLECTOR_CONFIG" --data-dir "$CUSTODY_DIR"
```

Start continuous copying in the foreground:

```sh
bin/hsm-retain serve --config "$COLLECTOR_CONFIG" --data-dir "$CUSTODY_DIR" \
  --listen 127.0.0.1:8091
```

Use Ctrl-C in that terminal to stop it. Run `serve` again to resume the same retained prefix. A second writer is refused by an exclusive lock. For unattended operation, the collector owner must configure a process supervisor and independent monitoring. The [optional dependency supervisor](supervision-preflight.html) integrates an explicitly selected witnessed profile with `labctl start`; it never enrolls a local store or installs an OS startup task automatically. During [working-lab staging](activation-plan.html#recorded-dependency-staging-and-refreshed-recovery), use `check --unbound-source` only and leave collection off.

In another terminal:

```sh
bin/hsm-retain status --config "$COLLECTOR_CONFIG" --data-dir "$CUSTODY_DIR"
curl --fail http://127.0.0.1:8091/readyz
curl --fail http://127.0.0.1:8091/status
curl --fail http://127.0.0.1:8091/metrics
```

Expected: `ready: true`, the latest retained sequence, the last observed witness sequence, lag, last-success time and database size. Saved CLI status recalculates age when read. HTTP status also becomes stale if a long collection attempt blocks progress. These are time-bounded observations, not a fresh independent verification of every later operation. `status` exits nonzero and `/readyz` returns 503 for unhealthy custody. `/healthz` only establishes that the monitoring process is alive. If the process stops entirely, monitoring must alert on a missing/unreachable scrape.

Monitoring text contains counts, timestamps and fixed failure categories; it omits token selectors, usernames, source origins and credentials. The retained journal and recovery export contain authorized audit metadata and must remain private.

## Alerts and deterministic recovery

| Alert or failure | Meaning and response |
| --- | --- |
| `stale_evidence` | No successful observation within the configured age budget. Check process, source/witness access and storage. A stopped collector's old status must not be treated as healthy. |
| `journal_lag` | The last observed witness head exceeds the retained prefix by more than `max_lag_records`. Quiesce writers, restore access and verify catch-up. |
| `source_authentication` | Auditor access is missing, expired, revoked or no longer authorized. Reissue/rotate through the normal identity lifecycle, save privately, then update the credential file reference. |
| `source_unavailable` / `source_history_unavailable` | Source transport or the required journal range is unavailable. Preserve custody; restore the intended endpoint or investigate loss. |
| `witness_unavailable` | A fresh pinned checkpoint cannot be obtained. Restore the original witness; do not replace its identity to hide the gap. |
| `storage_failure` / `capacity_exceeded` / `storage_pressure` | Writes failed, the configured budget is exhausted, or database usage reached 85%. Preserve the store, restore writable capacity or explicitly increase its budget. No records are automatically pruned. |
| `integrity_error` | Retained/source evidence or witness binding differs. Preserve all copies and investigate. No reset-to-genesis or automatic witness rebinding is provided. |
| `catchup_budget_exceeded` / `transport_budget_exceeded` | A cycle exceeds the bounded 100,000 new-record or 64 MiB input budget, or a response exceeds 2 MiB. This profile does not qualify larger bootstrap/catch-up workloads. |
| `configuration_error` / `clock_anomaly` | Private configuration is invalid/unreadable or saved times are unexpectedly in the future. Restore reviewed configuration and correct the clock. |

Configuration and private credentials are reloaded each cycle. Replace configuration atomically, keeping it mode `0600`. Changing the source origin is an explicit trusted-operator action; the persisted witness stream/pin remains fixed. The collector never rotates credentials, broadens roles or changes token policy itself. A quiet source is still contacted each cycle so revoked access is detected.

The [sample Prometheus rules](assets/retention-alerts.yml) cover unavailable monitoring, failed readiness, stale evidence, lag and storage pressure. Configure your own scrape target and notification destination. Providing rules and observed health failures does not establish email, desktop or Alertmanager delivery. Health listeners bind only to loopback. A remote monitor needs an explicitly managed local agent/tunnel.

## Export custody for strict platform recovery

Quiesce source writers and wait for catch-up. Keep the original witness available with its retained signing identity and database. Export to a new private absolute path outside `CUSTODY_DIR`:

```sh
bin/hsm-retain export --config "$COLLECTOR_CONFIG" --data-dir "$CUSTODY_DIR" \
  --output "$RECOVERY_JOURNAL"
bin/hsm-audit --witness-config "$AUDIT_OBSERVER_CONFIG" --input "$RECOVERY_JOURNAL" \
  --checkpoint-output "$RECOVERY_CHECKPOINT"
```

Export reads a consistent committed database snapshot, verifies every retained body and its checkpoint, and requires exact agreement with a fresh witness head. It needs no source API request, source journal, engine or token PIN. Existing output paths are refused and successful output is mode `0600`. Active writers may advance the head during export; a safe failure requires investigation and a new output path, not a retry of a cryptographic mutation.

Supply this verified JSONL as `--audit-journal` to the [format-2 recovery command](audit-adoption.html#recover-into-fresh-storage), along with the authenticated platform archive, separately held age identity and original witness writer configuration. Later audit evidence does not reconstruct post-backup key, PIN or policy values. Review the recovery point before application admission.

If retained history is behind the fresh witness and the missing source bodies are gone, export and recovery refuse completion. Preserve all evidence. This implementation supplies no audit-gap override or zero-loss recovery claim.

## Qualification and cleanup

Build/load separate candidate images and create a private-context cluster using the [audit rehearsal procedure](witnessed-audit.html#run-the-disposable-kubernetes-rehearsal). Before its cluster cleanup, run:

```sh
KUBECONFIG="$AUDIT_PRIVATE/kubeconfig" python3 tests/qualify_audit.py \
  --context "kind-$AUDIT_CLUSTER" --hsm-image hsm-lab/server:audit \
  --client-image hsm-lab/client:audit --witness-image hsm-lab/witness:audit \
  --retention --output outputs/audit-retention-qualification.json
```

This variant includes enrollment and full recovery, runs a separate collector process with private custody outside the Kubernetes source volumes, and exercises actual protected RSA signing. It injects invalid collector access, unwritable custody, collector/witness outages and restart. For recovery, it retains post-backup operations, removes the fixture's source journal and manual export from use, and verifies recovery using only independently retained event bodies. It then restores the old journal only to demonstrate that the witness fences the older writer. No working-lab state is used. The qualifier stops only owned processes, removes its private fixture credentials/custody and deletes its namespace. Delete only the private cluster created by the rehearsal procedure.

Go race tests additionally exercise fixed-prefix copying during active writes, forked/modified/omitted evidence, source TLS/redirect rejection, storage exhaustion with atomic rollback, tampered retained storage, exclusive writers, stale health, witness-identity changes and refusal to export a missing tail. Retain PASS and FAIL receipts with their source/image scope. The [local ARM64 receipt](assets/audit-retention-qualification.json) records **20 passing acceptance groups**, namespace/private-cluster cleanup, selected source fingerprints, image identities and the collector binary hash. It independently verified retained recovery evidence through sequence 1145. Its pre-commit base and dirty-tree status are explicit. CI repeats this slice on AMD64 with its own commit-specific receipt. The initial failed pause drill remains under `outputs/audit-retention-first-pause-fail.json`; its in-container force-stop attempt was replaced with a scoped kind-runtime stop of only the owned fixture container. The loss drill explicitly waits for a fresh-checkpoint catch-up boundary before stopping the source.


## Working-lab activation preparation

Follow the [working-lab activation plan](activation-plan.html) for fresh encrypted backup custody, isolated recovery acceptance, existing-key/PIN preservation, operator decisions and ordered enrollment/retention/scanner gates. Preparation does not bind the live store or publish an endpoint. A witnessed full restore against the live witness fences its older writer and is not a parallel rehearsal.


## Dependency supervision and activation preflight

Use [startup supervision and preflight](supervision-preflight.html) for stage-specific readiness, pinned witness/collector profiles, image checks before maintenance, owned-child recovery and opt-in boot templates. The default local lab is unchanged; configuring supervision does not enroll a store. Metadata reads can advance audit observations, but the preflight changes no keys, PINs, roles, policy or workload state.


## Operational health and owner acceptance

Use [operational acceptance and alerts](operational-acceptance.html) for read-only health, sanitized/deduplicated notification attempts, private non-installing startup/health drafts and synthetic network-enforcement qualification. Actual desktop display, host-job registration, login/reboot and off-device custody remain explicit owner gates. The working source stays in local audit mode and the collector stays off until separately accepted enrollment.


## Isolated TLS renewal and collector rotation

The [renewal qualification guide](tls-credential-renewal.html) exercises a controlled witness leaf/key replacement under unchanged CA/signing trust, finite collector credential activation/expiry/revocation/recovery, failure visibility and verified journal continuity in a private disposable Kubernetes cluster. It leaves working keys, PINs, credentials, profiles and PVCs unchanged. Hot reload, zero downtime, issuer/signing-key rollover, off-device custody and working-lab activation remain separate gates.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
