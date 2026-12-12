Blurb: Independently retain audit checkpoints, verify exported evidence and rehearse tampering without changing the existing lab.

<span class="status implemented">IMPLEMENTED AND TESTED · BOUNDED LOCAL REHEARSALS</span>

## Scope and trust boundary

P3 adds a versioned audit journal and a separately administered checkpoint witness. The existing working lab keeps its current local audit mode during development. Fresh-store use and unpartitioned existing-store enrollment/full recovery have bounded local runtime evidence. Production promotion and actual working-lab adoption are separate gates in [issue #3](https://github.com/fkadusei/pkcs11-soft-hsm/issues/3).

The first delivery supports a local rehearsal and a documented remote witness deployment. A local process or Kubernetes namespace on the same laptop shares the host/cluster administrator trust boundary. Its separation is a **simulation of independent ownership**. An independently administered remote host retains checkpoints beyond the HSM database owner's mutable storage.

Host administrators remain trusted to run the intended software and report operation metadata honestly. The witness can detect changes to previously witnessed history. It cannot establish that an engine operation actually happened, protect live HSM memory from its host administrator, or supply physical tamper protection. A compromised witness owner or signing key defeats that witness's assurances.

<img class="diagram" src="assets/audit-witness.svg" alt="Separate HSM, witness and observer trust boundaries with hash checkpoints and independently verified evidence">

## Journal and checkpoint protocol

`witnessed-audit-v1` uses immutable, sequenced intent and completion records with SHA-256 links. Mutable operational audit views remain projections whose contents must match the journal. Intent is retained before execution. Completion records preserve the actual result, execution classification and uncertainty. Interrupted operations remain unresolved.

A witness receives only the stream identity, sequence, previous hash and next hash. It durably accepts a contiguous chain and rejects gaps, forks and conflicting retries. It signs acknowledgements with a separately held Ed25519 key. Its private signing key, database and observer credential never belong in the HSM volume.

The HSM pins the witness public key. Fresh head queries include an unpredictable nonce, preventing a captured older signed response from satisfying a new query. TLS authenticates the remote endpoint, with bearer credentials authorizing a writer or a separate observer. Observers cannot append. Redirects, insecure remote HTTP and secret-bearing URLs are rejected. Explicit literal-loopback HTTP is restricted to local rehearsal.

Keep writer credentials separate from human management access. Deliver the public pin and observer credential through an independently authenticated channel. Matching a public pin learned solely from the HSM under inspection cannot establish independent witness identity.

## Required failure contracts

- Critical management and native operations require witnessed intent before admission and witnessed completion before releasing results.
- A completion acknowledgement failure means the operation may have executed. Preserve its evidence and require inspection before retrying a mutation.
- Integrity diagnostics and evidence export remain accessible to authorized audit observers during witness outages. They report pending/unverified state without claiming fresh success.
- The cleanup-only exception retains local intent/completion and marks its deferred witness status. It cannot release a cryptographic result.
- Restart and restore checks compare the complete local journal with independently retained witness state. A stale or divergent store must not silently start a new stream.

## Qualification before promotion

Use synthetic keys, identities and credentials in disposable storage. Keep witness signing material outside HSM mounts. Required cases cover ordinary management/native operations, concurrent writers, idempotent acknowledgements, projection modification, journal modification, omission, truncation, rollback, restart, stale restored storage, witness absence, acknowledgement loss, invalid credentials, observer write denial, wrong pins, TLS trust failure and replayed responses.

Every runnable command in the developer/operator procedure must be executed against disposable lab state. Record exact source/image versions, environment, results, cleanup and remaining limitations. Keep implemented, tested, simulated and planned labels distinct. The [roadmap](roadmap.html), [architecture](architecture.html), [threat model](threat-model.html) and [verification register](verification.html) must agree before promotion.

## Delivery sequence

After witnessed-audit qualification, deliver secure read-only scanner access, broader per-key controls and exact-operation quorum, then qualified replication/failover. Release versions, upgrade/rollback evidence, observability, developer/operator examples and lab materials accompany each milestone. The normal lab remains usable throughout development, with explicit adoption and migration steps.

## Run the disposable Kubernetes rehearsal

Prerequisites are Docker, kind, kubectl, Go with a C compiler, Python 3 and OpenSSL. Run from the checkout. The image tags below are separate from the working lab's `:local` tags.

```sh
. deploy/versions.env
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target hsm -t hsm-lab/server:audit .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target client -t hsm-lab/client:audit .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target witness -t hsm-lab/witness:audit .
AUDIT_PRIVATE=$(mktemp -d)
AUDIT_CLUSTER=hsm-audit-$(date +%s)
kind create cluster --name "$AUDIT_CLUSTER" --kubeconfig "$AUDIT_PRIVATE/kubeconfig" --wait 120s
kind load docker-image hsm-lab/server:audit hsm-lab/client:audit hsm-lab/witness:audit --name "$AUDIT_CLUSTER"
KUBECONFIG="$AUDIT_PRIVATE/kubeconfig" python3 tests/qualify_audit.py \
  --context "kind-$AUDIT_CLUSTER" --hsm-image hsm-lab/server:audit \
  --client-image hsm-lab/client:audit --witness-image hsm-lab/witness:audit
kind delete cluster --name "$AUDIT_CLUSTER" --kubeconfig "$AUDIT_PRIVATE/kubeconfig"
rm -f "$AUDIT_PRIVATE/kubeconfig"
rmdir "$AUDIT_PRIVATE"
```

Only delete the cluster successfully created by this procedure. The private kubeconfig isolates it from your normal Kubernetes context. The qualifier creates and deletes its own namespace. It generates disposable TLS and authentication material, uses separate witness and HSM claims, and keeps ordinary client mounts restricted to the gateway. A qualification-only inspector represents the trusted database owner. It is not part of a product deployment.

The receipt is `outputs/audit-qualification.json`. A failed command retains a FAIL receipt. Expected success includes witnessed management operations, independently verified protected-key signing, observer authorization, modified/truncated export rejection, restart continuity, outage denial and recovery. Local Kubernetes separation is simulated ownership even when every functional check passes.

## Developer integration and verification

The native PKCS#11 client module and application authentication sequence remain the same. Witness configuration belongs to the HSM service. Applications never receive witness signing keys or writer credentials.

Authenticated `GET /api/v1/status` exposes `audit_profile`, either `local` or `witnessed-audit-v1`. Authorized administrators and auditors can call `GET /api/v1/audit/integrity` and export the complete journal through `GET /api/v1/audit/export`. These diagnostic paths remain accessible during witness outages. Integrity inspection may synchronize already retained metadata. It cannot authorize engine use or administrative changes.

Build the tools with `make cli audit-tools`. Quiesce application writers, then export and independently verify. Provide an existing private management credential through its file. Use a separate observer configuration whose public pin and credential were delivered by the witness owner.

```sh
bin/hsmctl --url http://127.0.0.1:8084 --token-file "$HSM_CREDENTIAL_FILE" \
  audit-export audit-evidence.jsonl
bin/hsm-audit --witness-config "$AUDIT_OBSERVER_CONFIG" --input audit-evidence.jsonl \
  --checkpoint-output observer-checkpoint.json
```

Keep the saved observer checkpoint outside both the HSM and witness systems. Subsequent verification can use `--previous-checkpoint observer-checkpoint.json` and a different `--checkpoint-output` path. This checks that the freshly observed history extends the earlier independently retained checkpoint. The rehearsal exercises that continuity after restart.

The exporter refuses overwrites, saves mode 0600 and rejects incomplete or oversized downloads above 256 MiB. Exports use a fixed sequence boundary, stream without holding the audit admission lock during network writes, and recheck observer authority between batches of 128 records. The independent verifier reads JSONL incrementally and requires a fresh nonce-bound witness head. Modified, omitted, reordered or truncated evidence fails. A locally rebuilt chain also fails to match the retained witness hash. An archived receipt alone establishes only its historical checkpoint. Active writers can advance the head while you export, causing a safe verification failure. Quiesce them and export again to a new file.

A verified chain establishes consistency with retained witness checkpoints. It does not independently establish the truth of the HSM's reported operation metadata.

## Deploy a separately administered remote witness

Remote ownership, firewall rules, DNS and certificate issuance require verification in your intended environment. The local rehearsal tests the TLS and protocol implementation. It does not qualify an independent remote operator or production network.

On the witness owner's Linux host, build the witness image from the reviewed source revision. Create a private named volume and initialize the witness identity once. The initial administrative ownership change below applies only to that new volume.

```sh
docker volume create hsm-audit-witness
docker run --rm --user 0 --entrypoint sh \
  --mount source=hsm-audit-witness,target=/state hsm-lab/witness:audit \
  -c 'chown 10001:10001 /state'
docker run --rm --mount source=hsm-audit-witness,target=/state \
  hsm-lab/witness:audit init --directory /state/identity
```

Provision a valid server certificate and private key for the intended DNS name. Make the mounted TLS key readable by UID 10001 with narrowly restricted permissions. Publish only the witness TLS port through the approved firewall. The following template assumes `/etc/hsm-witness/tls/server.crt` and `server.key` have already been provisioned.

```sh
docker run -d --name hsm-audit-witness --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount source=hsm-audit-witness,target=/state \
  --mount type=bind,src=/etc/hsm-witness/tls,dst=/tls,readonly \
  -p 8443:8443 hsm-lab/witness:audit serve \
  --directory /state/identity --listen :8443 \
  --tls-cert /tls/server.crt --tls-key /tls/server.key
```

Keep `signing.seed`, `witness.sqlite` and its SQLite companion files on the witness owner's system. Deliver `stream.id` and `public.key` through an authenticated channel. Deliver `writer.key` privately only to the HSM service, and `reader.key` privately only to the independent observer. Do not print credentials into terminal history, documentation, tickets or chat.

Prepare an owner-only HSM client configuration. The identifiers and public pin below are placeholders for the independently delivered values. They are public metadata. The credential itself stays in a separate mode-0600 file.

```json
{
  "url": "https://audit-witness.example.net:8443",
  "stream": "<64 lowercase hexadecimal stream identifier>",
  "public_key": "<64 hexadecimal public key>",
  "credential_file": "/run/witness/writer.key",
  "ca_file": "/run/witness/ca.pem",
  "timeout_ms": 2000
}
```

Use an empty `ca_file` only when the witness certificate chains to the system trust store. Remote HTTPS is mandatory. The client never disables certificate verification and refuses redirects and credential-bearing URLs. The writer and observer credentials are distinct. The observer configuration uses the same independently authenticated public pin and stream but points to its own `reader.key` file.

For fresh storage, deploy a **new, isolated HSM store** with the private configuration mounted read-only, and set `HSM_AUDIT_WITNESS_CONFIG` to that file. The configuration and writer credential must be readable by the HSM service owner with mode 0600. Keep the witness database, signing seed and observer credential outside all HSM mounts. The checked-in rehearsal demonstrates the file-permission initialization pattern. Existing unpartitioned stores require [offline inspection/enrollment](audit-adoption.html); existing P1 stores use the separately qualified [partition-bound procedure](p1-witness-recovery.html), before daemon startup with the original configuration.

Before accepting the remote deployment, repeat authorized signing, independent verification, wrong-credential/pin/CA rejection, observer write denial, service restart, witness outage and state-rollback exercises. Confirm mount and network isolation in the actual environment. Record the independently administered witness owner and restoration policy with the evidence.

## Failure handling and current adoption limits

An unavailable witness denies new critical operations. If an operation already executed but completion acknowledgement fails, its locally retained completion records the actual outcome and the gateway withholds the result. Inspect evidence before retrying a mutation. Reconnection verifies the retained witness prefix before publishing pending records.

Only `C_Finalize`, `C_CloseSession`, `C_CloseAllSessions` and `C_Logout` may use the cleanup exception. Their intent and completion must still be durable locally, and their completions are labelled `witness deferred for resource cleanup`. These calls do not release cryptographic results. Other operations cannot claim that exception. Pending cleanup evidence is synchronized after witness recovery. A TCP listener or healthy gateway alone does not establish witness readiness. Require `GET /api/v1/audit/integrity` to report `verified` against a fresh checkpoint before resuming cryptography.

A witnessed store requires its original stream and public pin on restart. Removing the configuration cannot select local-only auditing. A stale restored HSM database is rejected when the retained witness is ahead. A witness behind an acknowledged local checkpoint is also rejected. Preserve both stores for investigation. Do not initialize a replacement stream to conceal a gap.

The [enrollment and witnessed recovery guide](audit-adoption.html) supports explicit offline adoption of an existing unpartitioned store and format-2 full-platform recovery with the original witness and complete independent journal. Separate [P1](p1-witness-recovery.html) and [P2 sign-only](p2-witness-recovery.html) partition profiles have their own reviewed bindings and local evidence. Historical events remain unwitnessed at original execution. Missing journal bodies cannot be recovered from witness hashes. The [continuous collector](audit-retention.html) addresses bounded asynchronous journal custody. Independent remote custody, synchronous/zero-loss retention, witness signing-key rotation, segmented export and sustained-capacity promotion remain separate gates. Existing local-audit recovery retains its format-1 procedure. Working-lab enrollment remains an explicit operator decision.

The witness itself is trusted durable state. Its owner must preserve its signing identity and complete checkpoint database together. Simultaneously rolling back the HSM and witness behind every independently retained checkpoint cannot be detected by those two rolled-back copies alone. Independent observers should retain their prior verified checkpoints outside both systems as part of their recovery controls.


## Reproduce adversarial journal checks

These tests use temporary stores and an actual TLS witness service. They modify projections and records, omit entries, truncate history, open a stale SQLite snapshot, lose acknowledgements, check unresolved outcomes and exercise observer checkpoint rollback. They do not accept a working-lab path.

```sh
go test -race ./internal/auditlog ./internal/auditwitness ./internal/control
```

On Linux the control tests also exercise the native policy lease directly, withholding an executed result when completion acknowledgement fails and allowing only the documented durable cleanup exception. This is separate from the actual PKCS#11 engine exercise in the Kubernetes receipt.


## Recover an individual administrator while retaining the witness

For a witnessed store, stop the HSM service and preserve its original store, witness identity and checkpoints. Supply the original private writer configuration to the existing offline recovery command. The command verifies journal/witness continuity before issuing replacement access. A stale restored store or unavailable witness fails recovery. The local-only recovery invocation cannot bypass a witnessed store's binding.

```sh
hsm-server recover-management --data-dir /data --name ADMINISTRATOR \
  --output /private/recovered-admin.key \
  --witness-config /run/witness/config.json
```

Run this inside the stopped service's controlled Linux environment with its existing private store and configuration. The Kubernetes rehearsal executes it with synthetic identities, verifies that old access is invalid, independently verifies the extended audit chain and signs with the same protected key afterward. The replacement credential must be saved privately and verified before cleanup, following the [management recovery guide](credential-recovery.html). For full-platform recovery, follow the separate [witnessed cold-recovery procedure](audit-adoption.html#recover-into-fresh-storage).


## Recorded qualification evidence

The [local ARM64 receipt](assets/audit-qualification.json) records ten passing Kubernetes acceptance groups, explicit cleanup-only admission during witness outage, retained observer-checkpoint continuity and offline administrator recovery with protected-key continuity. It contains selected source fingerprints, image identities, its pre-commit source base and dirty-tree state, and successful namespace cleanup. CI repeats the same suite on AMD64 and uploads its own commit-specific receipt.

Go race tests cover journal/projection modification, omission, truncation, stale restored snapshots, interrupted operations, lost acknowledgements, observer write denial, checkpoint forks/gaps, nonce replay, incorrect pins/CA trust, retained-checkpoint rollback and non-blocking export admission. The Linux policy test separately verifies withholding a completed native result after witness acknowledgement loss. These are bounded tests, with local ownership separation explicitly simulated. A separate [fourteen-group enrollment/recovery receipt](audit-adoption.html#reproduce-and-verify-the-rehearsal) covers existing unpartitioned stores. Independent remote environment acceptance and broader promotion remain open.

Two earlier local FAIL receipts remain under `outputs/audit-qualification-first-fail.json` and `outputs/audit-qualification-recovery-pause-fail.json`. The first exposed a denial occurring at SDK initialization before discovery. The second exposed the fixture's direct process-control invocation in the slim image. The passing run handles initialization denial explicitly, uses the shell's built-in process control, and completes both the open-session cleanup and offline-recovery exercises. Historical failures are not relabelled as passes.


The first AMD64 audit run passed its first eight groups but failed at the first native operation after witness restart. The fixture now waits for a verified fresh witness checkpoint before that operation, instead of relying on gateway health alone. It does not retry signing. Native failures retain only bounded phase, class, line and numeric return-code metadata. The earlier CI receipt remains under `outputs/audit-ci-before-readiness.json`; the updated local ten-group run passed with cleanup.


## Witness archive recovery inspection

Use [isolated witness recovery](witness-recovery.html) to authenticate a retained witness snapshot, check its exact signed boundary and start a commit-disabled clone with no HSM attached. This uses fresh private Kubernetes storage and measured egress admission, not replacement of the live witness. It does not qualify remote ownership, original TLS/service-config restoration or recovery from unavailable removable media.
