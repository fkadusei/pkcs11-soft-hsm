Blurb: Rehearse witness-only recovery into private disposable Kubernetes storage, with pinned checkpoint continuity and a listener that cannot commit.

<span class="status implemented">IMPLEMENTED AND LOCALLY TESTED · WORKING SOURCE STILL LOCAL</span>

## Scope and safety boundary

This is **witness-only recovery inspection**, separate from [HSM full-platform recovery](platform-recovery.html) and [two-drive custody](offdevice-custody.html). It does not enroll an HSM, activate a replacement witness or establish off-device custody. The working lab stays in local audit mode, with its original keys/PINs, source volume and witness intact.

The recovered service runs in a newly created kind cluster with a private kubeconfig and fresh PVC. No HSM, Service, Ingress or host port-forward is created. The witness listens only on the pod's `127.0.0.1:8443`, with `--observer-only`: even its original writer credential receives **405** for commits. A same-pod inspector uses HTTPS and independently pinned signing identity to read nonce-bound checkpoints. Before recovered authority enters the pod, a reachable synthetic TCP canary must become unreachable under a default-deny network policy. Failure stops the run; creating a policy alone is not evidence of enforcement.

This is a same-host rehearsal: Docker, Kubernetes and host administrators remain trusted. The bounded TCP egress check does not prove host isolation, all-protocol/IPv6 enforcement or independent remote administration.

## Inputs and trust

The supported archive is the bounded `hsm-lab-witness-custody` version-1 age-encrypted tar snapshot, containing exactly a manifest and six state files: `signing.seed`, `public.key`, `stream.id`, `writer.key`, `reader.key` and `witness.sqlite`. Capture SQLite with its consistent backup API; never substitute a loose live database/WAL copy.

Recovery requires the **independently trusted ciphertext SHA-256**, original signing public pin and independently retained signed checkpoint. The state must match that checkpoint **exactly**, including its stream, sequence and head. The helper validates age authentication, all file sizes/digests, seed-to-public-key correspondence, SQLite integrity/identity and every checkpoint link before publishing a new target. A signed checkpoint retrieved solely from the same untrusted backup cannot prove current freshness; retain the expected anchor independently and update it with custody.

Supported inputs use one X25519 age identity, including standard `age-keygen` comment lines. Multiple identities and other recipient types are rejected by this profile. Plaintext is limited to 16 MiB; ciphertext to 17 MiB. Each identity/credential file is limited to 8 KiB, matching the running witness reader; the manifest is limited to 64 KiB. Unsafe/duplicate tar members, links, missing files, mismatched identities, corrupt databases and wrong/truncated/gapped history reject. This is a bounded simulator profile, not a vendor recovery-domain format or a migration protocol.

The real retained archive currently contains **genesis, sequence 0**. The synthetic profile contains two checkpoints to exercise nonempty history. Neither establishes complete future recovery of a later witnessed stream; that also needs current witness state, published format-2 platform backup and complete externally retained event bodies.

## Build the recovery tools

Run from a trusted checkout on a compatible Linux/macOS host with Go, Docker, kind, kubectl, OpenSSL and Python 3.11+. No token PIN is required by this witness-only procedure.

```sh
# Creates one engine-free qualification tag; never replaces server:local or the working witness tag.
docker build -f Dockerfile.witness -t hsm-lab/witness:recovery-qualification .
TOOLS="$(mktemp -d "${TMPDIR:-/tmp}/hsm-wr-tools.XXXXXX")"
chmod 700 "$TOOLS"
GOBIN="$TOOLS" go install filippo.io/age/cmd/age@v1.3.2 filippo.io/age/cmd/age-keygen@v1.3.2
```

The qualifier builds private host `hsm-witness`/`hsm-audit` binaries from the selected source. Its witness image is engine-free; the inspector uses the existing client image. Node/client/witness image IDs and selected source fingerprints belong with the receipt. The default disposable node image is `kindest/node:v1.36.1`; select another reviewed compatible tag with `--node-image` and rerun enforcement/compatibility checks.

## Run the synthetic qualification

```sh
python3 tests/qualify_witness_recovery.py \
  --age "$TOOLS/age" --age-keygen "$TOOLS/age-keygen" \
  --output outputs/witness-recovery-synthetic.json
```

This creates disposable signing/service/age credentials and a consistent two-checkpoint SQLite snapshot, then uses the same recovery command and isolated service path as the real archive run. It does not contact the working lab. A zero exit requires every acceptance group, owned cluster/PVC cleanup and preservation of the original default context. CI uses synthetic material only and uploads its own receipt.

## Rehearse the retained working genesis archive

Only run this opt-in form after reviewing the private custody and staging selections. It uses the existing saved management profile for read-only continuity checks; it never opens or prints token PIN files or human management credentials itself.

```sh
python3 tests/qualify_witness_recovery.py \
  --custody-selection "$PWD/.lab/offdevice-custody.json" \
  --working-context kind-agent-platform \
  --working-staging "$PWD/.lab/activation-staging.json" \
  --age-keygen "$TOOLS/age-keygen" \
  --output outputs/witness-recovery-working.json
```

The script verifies the frozen custody inventory before using its ciphertext, public pin and retained checkpoint. The separate age recovery identity is consumed only by the **host recovery process**, never uploaded to Kubernetes. Decrypted witness material is staged in owner-only temporary host storage, then transferred internally to the new private PVC after the denial control passes. Secret values, plaintext and raw tool errors are suppressed in output. Cleanup removes owned files/cluster resources; this is not forensic zeroization.

Before and after, verify original source PVC/deployment/pod continuity, token/identity/policy/partition/fault/PIN-reminder metadata, unchanged staging profile, original witness PVC/deployment/pods and fresh signed genesis. The script must fail if those continuity checks differ. It never restarts or scales the working source/witness, selects a witnessed profile, starts the collector, initializes a replacement identity or runs an HSM platform restore.

The clone uses **new disposable TLS material**, not the original endpoint certificate/issuer. Thus this qualifies signing-identity/checkpoint recovery and fixture TLS verification, not recovery of the separately encrypted TLS/service configuration. Use the separate [original TLS/service configuration profile](tls-config-recovery.html) for that scope; the default signing-state receipts below still cover fixture TLS only.

## Offline recovery command contract

The underlying command prepares files only:

```sh
go build -o "$TOOLS/hsm-witness" ./cmd/hsm-witness
"$TOOLS/hsm-witness" recover \
  --archive "$WITNESS_ARCHIVE" \
  --identity-file "$SEPARATE_AGE_IDENTITY" \
  --archive-sha256 "$TRUSTED_CIPHERTEXT_SHA256" \
  --public-key "$TRUSTED_PUBLIC_PIN" \
  --checkpoint "$TRUSTED_SIGNED_CHECKPOINT" \
  --target-dir "$NEW_PRIVATE_PARENT/restored-witness"
```

The parent must be an existing owner-only directory; the target must not exist, even empty. A PASS receipt reports six validated files and `live_activation_performed: false`. Failed authentication/validation must leave no published target. Publication is preparation, not atomic service activation: interruption during final file publication can leave an incomplete directory; never admit it without a complete PASS receipt. Never supply a live witness directory as the target.

If inspecting it manually, preserve the same isolation and use `serve --observer-only` with explicit TLS and literal-loopback binding. Omitting `--observer-only` enables normal writer behavior; do not use a normal writable clone of the original stream for a parallel rehearsal. Observer-only mode still opens SQLite on its disposable copy; its promise is **no checkpoint commits**, not a byte-read-only filesystem.

## Verification and cleanup

Admission requires two consecutive denied probes against a still-live canary, with bounded reconciliation time. Before pod replacement the startup marker is removed; the replacement service waits for that network gate before reading restored authority again. Receipts retain attempt counts, including connections observed before admission. This is a service-admission condition, not a claim that Kubernetes policy is instantaneous.

Expected evidence covers authenticated restore, no overwrite, wrong-key/corruption rejection, measured egress denial before key transfer, original pin/stream/checkpoint continuity, fresh nonces, writer/observer commit denial, wrong signing pin/observer credential rejection, and pod replacement preserving the fresh PVC and logical database.

The qualifier deletes only the randomly named cluster it created, through its private kubeconfig. A failure receipt must retain cleanup/context outcomes. If cleanup cannot be confirmed, inspect the exact receipt/owned cluster before rerunning; never delete the working cluster or use broad Docker pruning. Temporary host material must be removed, and the real ciphertext/inventory must still match their original digests.

The dated custody pack remains immutable. Newly qualified recovery tools are not silently inserted into its existing software archive. Refresh the pinned software bundle, backup where needed and independently retained inventory before a later approved off-device transfer. Actual drive encryption, copying, reconnect/unlock tests and recovery **from copied media** remain deferred until the two drives are available.


## Qualification evidence and corrections

The [local synthetic receipt](assets/witness-recovery-synthetic.json) records **nine passing groups** using a two-checkpoint fixture, cleanup and default-context preservation. Selected source fingerprints and actual image/verifier identities define its pre-commit scope; CI repeats the synthetic profile against the pushed source.

Three earlier failures are retained. The [initial archive attempt](assets/witness-recovery-synthetic-first-failure.json) stopped before creating a target/cluster; a dedicated synthetic Go regression reproduced standard commented age identity-file rejection, now corrected using the maintained age identity parser. The [older client-image attempt](assets/witness-recovery-synthetic-client-failure.json) passed the egress gate but could not run the absent `hsm-audit` tool. The qualifier now supplies a freshly built, hashed Linux verifier only to the inspector. The [restart admission attempt](assets/witness-recovery-synthetic-admission-failure.json) passed recovered-service cryptographic checks but observed a permitted canary connection immediately after pod replacement. The new startup marker/barrier requires two consecutive denials against a live canary before the replacement witness resumes; four host tests cover transient allow, permanent allow, dead canary and invalid observations. Every failed fixture was cleaned; none claims recovery acceptance.

The full Go race suite and static checks pass, alongside **115 Python unit tests**. Malformed archives, traversal, links, duplicates, missing state, altered seed/pin/checkpoint/DB identity, gaps and truncation have separate Go rejection tests. The default signing-state rehearsal does not activate the working store, qualify original TLS/service-config restoration, verify PIN records or establish off-device recovery. Original TLS/service restoration is covered by the [separate extended profile](tls-config-recovery.html).


The [retained working-backup receipt](assets/witness-recovery-working.json) also records **nine passing groups**, restoring the frozen local genesis archive with the existing age identity. The original source/witness PVC, pod/deployment, token/authority/policy/partition/fault/PIN-reminder basis and reviewed profile matched before/after; original signed genesis remained sequence 0 and the default context was preserved. Owned cluster/PVC resources and private temporary files were removed. No key/PIN rotation, source/witness restart, collector startup, live enrollment or off-device transfer occurred. The frozen custody inventory/ciphertext stayed unchanged. This closes local witness signing-state recovery rehearsal only; copied-media recovery still requires its own evidence, while the [separate extended profile](tls-config-recovery.html) records original TLS/service-configuration recovery.


A final-review regression also reproduced an oversized-but-whitespace-valid identity being accepted by recovery even though the running reader would reject it. Recovery now enforces that same 8 KiB file bound, with a synthetic rejection test; no working identity values were changed.


## Persistent recovered-authority fence

New witness recoveries add `observer-only-recovery.flag` beside the exact validated six state files. Keep it when relocating recovered state. `serve` enforces read-only operation even if `--observer-only` is omitted; malformed fences reject startup. The original encrypted payload and its manifest remain unchanged. The flag is derived recovery metadata, not a seventh private archive member. The [stateful signing guide](stateful-signatures.html#authority-loss-and-coordinated-rollback) explains why a matching old source/authority pair cannot safely establish signing-index freshness. Do not remove this fence to admit an old key.
