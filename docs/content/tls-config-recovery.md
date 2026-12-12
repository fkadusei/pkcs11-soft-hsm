Blurb: Recover original TLS identity and service configuration into a private isolated rehearsal without activating the working store or reviving archived authority.

<span class="status implemented">IMPLEMENTED · LOCAL QUALIFICATION</span>

## What this qualifies

This extends [witness signing-state recovery](witness-recovery.html) with the original **CA certificate/key, server certificate/key, writer/observer credentials and configuration, collector credential/configuration and unselected activation profile**. It prepares a new private directory, then tests an isolated observer-only witness using the restored original server identity. It does not replace a working directory, enroll an HSM, start the original collector, install an OS trust root or issue another certificate using the original CA.

The working HSM stays in **local audit mode**, with its original keys/PINs and services preserved. Off-device recovery is still deferred until the two encrypted drives exist. Same-host Kubernetes/Docker administrators remain trusted; this is not independent remote custody or hardware isolation.

## Independently anchor both archives and TLS trust

The frozen custody inventory anchors `witness-state.age` and `witness-config.age`. State recovery requires the original signing public pin and independently retained signed checkpoint. Configuration recovery additionally requires the **original CA and server certificate DER SHA-256 fingerprints**, reviewed source context/namespace/PVC UID and original source origin.

For the working rehearsal, the script verifies the frozen inventory, checks a TLS connection to the reviewed original loopback witness using its existing CA, and compares the served certificate fingerprint with the original retained public certificate on the host. No original certificate, signing pin or trust setting is replaced to make recovery pass. Reading the original public trust and metadata is separate from restoring the encrypted copies.

`hsm-lab-staging-config-custody` version 1 contains exactly a manifest and these thirteen files:

| Group | Files |
| --- | --- |
| TLS issuer/server | `issuer/ca.pem`, `issuer/ca.key`, `issuer/server.crt`, `issuer/server.key` |
| Writer | `writer/config.json`, `writer/writer.key`, `writer/ca.pem` |
| Observer | `observer/config.json`, `observer/reader.key`, `observer/ca.pem` |
| Collector | `collector/config.json`, `collector/source-auditor.key` |
| Activation draft | `activation-profile.json` |

The helper authenticates the full age payload before parsing, verifies every manifest size/hash, and rejects missing, duplicate, unknown, traversing or linked members. Ciphertext is limited to 2 MiB and plaintext to 1 MiB. Service JSON/credential files follow the runtime's 8 KiB reader limit; other members are limited to 64 KiB. One standard X25519 age identity is required, with comment lines supported. Private inputs/outputs use owner-only storage; no key value, credential, plaintext archive or raw tool error is printed.

## Validate before publishing any target

Validation checks:

- Original CA/leaf fingerprints, issuer signature, CA/key and leaf/key pairs, certificate validity, server-auth usage and required DNS/IP names.
- Writer/observer signing pin and stream, matching credentials from separately recovered witness state, correct CA copies, HTTPS origins, timeouts and role-specific file references.
- Original source context/namespace/PVC binding, collector source/observer links, explicit loopback HTTP rehearsal setting and shared collector resource/staleness budgets.
- A separate staged witness namespace, private metadata references and an **unselected** activation draft whose custody confirmations remain false.

The supported service layout is the current unpartitioned local staging profile: an explicit loopback HTTP management source, HTTPS witness, pod-mounted writer reference and host observer/collector references. Unsupported layouts fail; this does not claim generic vendor/configuration migration or post-enrollment authority restoration.

Expired certificates fail validation. Recovery does not roll back time, disable name/chain verification or regenerate an original certificate to conceal an expiry. Renewal is a separate reviewed operation. A restored service credential likewise does not regain authorization merely because its old bytes were recovered: current expiry, revocation, generation and role still apply.

## Exact archival bytes and explicit isolated substitutions

The restored host directory contains the original thirteen files **byte for byte**, including their old absolute paths. These are data, not configuration to execute blindly. The qualifier creates separate test copies with only an allowlisted set of substitutions:

| Configuration | Permitted substitutions for the private fixture |
| --- | --- |
| Writer/observer | URL → same-pod `https://127.0.0.1:8443`; credential/CA paths → their recovered private copies |
| Collector | Source → same-pod `http://127.0.0.1:18084`; credential and observer-config paths → recovered private copies |

Signing authority, credential bytes, CA/leaf identity, HTTPS requirements, timeouts and collector budgets are preserved. Original live files and archived configuration bytes are not rewritten. The activation draft is never applied or selected.

The original **age identity and CA issuer private key remain on the host**. Only the server leaf/key, public CA, service credentials and relocated test configurations enter the fresh private PVC. The original CA key is validated against its certificate offline; no new certificate is issued with it. The restored witness listens on pod loopback with `--observer-only`, rejects all commits (including valid writers), and has no HSM attached. A measured default-deny network gate runs before upload and before restored-service restart. No original endpoint is contacted from inside this pod.

## Run the reproducible rehearsal

Build the engine-free qualification image and pinned tools using [the existing setup](witness-recovery.html#build-the-recovery-tools), then run from the repository root:

```sh
# Synthetic CI-equivalent source, certificates and credentials only.
python3 tests/qualify_witness_recovery.py --original-config \
  --age "$TOOLS/age" --age-keygen "$TOOLS/age-keygen" \
  --output outputs/witness-config-recovery-synthetic.json

# Explicit opt-in to the retained working configuration and read-only continuity checks.
python3 tests/qualify_witness_recovery.py --original-config \
  --custody-selection "$PWD/.lab/offdevice-custody.json" \
  --working-context kind-agent-platform \
  --working-staging "$PWD/.lab/activation-staging.json" \
  --age-keygen "$TOOLS/age-keygen" \
  --output outputs/witness-config-recovery-working.json
```

The qualifier owns a new random kind cluster/private kubeconfig/PVC, preserves the default context, and removes only its own resources. Before/after checks compare original source/witness PVCs, deployment/pod identity, token/authority/policy/partition/fault/PIN-reminder metadata, staging profile and fresh signed genesis. The retained ciphertexts and frozen inventory remain unchanged. Private temporary files are removed after the run; this is not forensic zeroization.

Expected: **13 passing acceptance groups**, zero exit, cleanup/context/source-continuity checks true, and `original_tls_configuration_recovery_qualified: true`. This does not set `ready_for_live_collection` or off-device custody true.

## Collector readiness without starting collection

The same-pod metadata fixture recognizes the recovered auditor credential and supplies synthetic finite-auditor metadata. A freshly built readiness-only verifier runs `hsm-retain check --unbound-source` against that fixture and the restored TLS witness. It creates no custody database, collects no journal and cannot reach the original source. Expired, wrong-role and denied fixture access must reject; this checks configuration plumbing and readiness rules, not current production authority or source-journal continuity.

Separately, the host sends a metadata-only `GET /api/v1/credentials` to the **reviewed original loopback source** with the recovered auditor credential. Its report records active finite access or rejection by current authority without exposing names or secret values. Redirects are refused, and network errors fail qualification rather than being labelled expiry. No credential is renewed, reissued or reauthorized. Normal source metadata reads may advance legacy audit observations.

The inspector's statically cross-compiled `hsm-retain-check` binary is used only for this no-storage readiness command; its SQLite-dependent `serve` workflow is neither started nor qualified by that binary. Original collector startup and bound-source catch-up remain separate post-enrollment gates.

## Offline command contract

The helper only publishes validated files to a **new nonexistent** target under a private owner-controlled parent:

```sh
go build -o "$TOOLS/hsm-witness" ./cmd/hsm-witness
"$TOOLS/hsm-witness" recover-config \
  --archive "$CONFIGURATION_ARCHIVE" --identity-file "$SEPARATE_AGE_IDENTITY" \
  --archive-sha256 "$TRUSTED_CONFIGURATION_SHA256" \
  --public-key "$TRUSTED_WITNESS_PIN" --checkpoint "$TRUSTED_SIGNED_CHECKPOINT" \
  --state-dir "$ALREADY_VALIDATED_WITNESS_STATE" \
  --ca-sha256 "$ORIGINAL_CA_DER_SHA256" --leaf-sha256 "$ORIGINAL_LEAF_DER_SHA256" \
  --source-context "$REVIEWED_CONTEXT" --source-namespace "$REVIEWED_NAMESPACE" \
  --source-pvc-uid "$REVIEWED_SOURCE_PVC_UID" --source-url "$REVIEWED_SOURCE_ORIGIN" \
  --target-dir "$NEW_PRIVATE_PARENT/restored-configuration"
```

A PASS reports thirteen validated files and false activation/custody fields. No archived URL is contacted and no archived path is followed. Authentication/validation failure leaves no published target; an existing target, even empty, refuses replacement. Publication is preparation, not atomic live activation: interruption during final publication can leave an incomplete directory, which must never be admitted without a complete PASS receipt.

## Qualification evidence and remaining gates

Local receipts and CI evidence below define the tested scope. The original frozen pack stays unchanged: refresh pinned recovery software, backup/boundary where needed and the independently held inventory before a future approved off-device transfer. Copied-media recovery, independent remote witness acceptance and actual working-lab enrollment remain gated. The separate [P1](p1-witness-recovery.html) and [P2](p2-witness-recovery.html) profiles have synthetic local recovery evidence; neither changes this frozen pack.


The [synthetic receipt](assets/witness-config-recovery-synthetic.json) and [retained working-configuration receipt](assets/witness-config-recovery-working.json) each record **13 passing groups**, with measured initial/restart network admission, exact original TLS/signing identity, service/readiness positive and negative cases, private PVC/pod replacement and fixture cleanup. Selected source, image and verifier hashes define each local pre-commit scope. The retained auditor credential was an active finite auditor when checked; that dated result does not guarantee future authorization. Source/witness continuity and default-context preservation passed; original collection/enrollment remained off and the frozen custody pack stayed unchanged.

The [first synthetic TLS fixture failure](assets/witness-config-recovery-strict-fixture-failure.json) is retained. Strict OpenSSL verification independently reproduced a missing Authority Key Identifier in the synthetic leaf. The fixture extensions were corrected; original certificates and TLS verification policy were not changed. The hostname negative test now requires the specific hostname-mismatch verification code rather than accepting an arbitrary TLS failure. All failed fixture resources were removed.

The full Go race suite and static checks passed, including certificate/key, expiry/name, credential/reference, archive-member, source-binding and activation/custody rejection cases. **119 Python unit tests** passed. Collector budget defaults and limits are now shared by the offline validator and existing collector without changing their accepted settings. CI runs both the original signing-state profile and this extended synthetic profile; no real recovery archive, key or credential is sent to GitHub.


A final privacy regression used a fake credential and two loopback listeners to reproduce forwarding on HTTP redirect in the newly added host probe. The probe now refuses redirects; the regression requires that the destination receive no request. The actual working-source metadata check returned directly, and no real credential was used in that redirect test.


The [first full CI receipt](assets/tls-config-ci-admission-failure.json) stopped after both recovery profiles passed: its unrelated provider-foundation pod could not be admitted because the new namespace's default service account did not yet exist. No provider tests ran in that failed attempt, and its namespace was removed. The fixture now explicitly creates its own service account and mounts no API token, rather than depending on asynchronous default-account creation. Provider checks and the unvalidated/blocked assurance contract are unchanged. CI cleanup skips an absent lab namespace while still reporting API errors, instead of treating an undeployed lab as a second stop failure.


The [local admission regression](assets/tls-config-ci-admission-fix.json) passed in a new private-kubeconfig cluster using the retained EC-provider image. The [full provider receipt](assets/tls-config-provider-regression.json) preserves the existing primitive, negative, native-EC and blocked-admission checks, with namespace cleanup. The default context was preserved and the owned cluster removed. An older local legacy-profile image was first rejected by the current-profile requirement; that requirement was not relaxed. This infrastructure correction leaves FIPS validation **unvalidated** and Level 1 readiness **BLOCKED**.


## Isolated TLS renewal and collector rotation

The [renewal qualification guide](tls-credential-renewal.html) exercises a controlled witness leaf/key replacement under unchanged CA/signing trust, finite collector credential activation/expiry/revocation/recovery, failure visibility and verified journal continuity in a private disposable Kubernetes cluster. It leaves working keys, PINs, credentials, profiles and PVCs unchanged. Hot reload, zero downtime, issuer/signing-key rollover, off-device custody and working-lab activation remain separate gates.


## Persistent recovered-authority fence

New witness recoveries add `observer-only-recovery.flag` beside the exact validated six state files. Keep it when relocating recovered state. `serve` enforces read-only operation even if `--observer-only` is omitted; malformed fences reject startup. The original encrypted payload and its manifest remain unchanged. The flag is derived recovery metadata, not a seventh private archive member. The [stateful signing guide](stateful-signatures.html#authority-loss-and-coordinated-rollback) explains why a matching old source/authority pair cannot safely establish signing-index freshness. Do not remove this fence to admit an old key.
