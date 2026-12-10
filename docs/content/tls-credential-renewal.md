Blurb: Rehearse witness leaf renewal and finite collector credential replacement without changing the working lab.

<span class="status implemented">IMPLEMENTED AND TESTED · ISOLATED RENEWAL PROFILE</span>

## Scope and preservation boundary

This profile uses a new random kind cluster, private kubeconfig, synthetic issuer/witness identities, management credentials, token PINs and fresh PVCs. It exercises the real witnessed HSM, native RSA signing, management credential lifecycle, independent verifier and continuous collector. The existing working lab remains in local audit mode, with its collector off and its keys, PINs, credentials, profiles and volumes unchanged. Drive custody and live enrollment remain separate gates.

The supported renewal is a **controlled witness restart** under the same trusted CA. The replacement has a new TLS leaf and private key; the witness signing identity, public signing pin, stream and checkpoint history remain unchanged. This does not qualify hot reload, zero downtime, issuer rollover, witness signing-key rotation, public management HTTPS or independent remote operations. The software remains FIPS-unvalidated.

TLS renewal and recovery differ: [configuration recovery](tls-config-recovery.html) restores an exact original certificate/key, including its expiry. Recovery does not make an expired certificate valid. This profile uses newly issued synthetic leaves to test the separately reviewed renewal procedure.

## Prerequisites and runnable qualification

Use Docker, kind, kubectl, Go, Python 3.11+ and OpenSSL/LibreSSL. Keep sufficient resources for a disposable cluster. For a fresh checkout, build dedicated tags using the pinned engine source; these commands do not overwrite the working `server:local`, rollback or retained recovery-pack tags:

```sh
. deploy/versions.env
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" \
  --target hsm -t hsm-lab/server:renewal-qualification .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" \
  --target client -t hsm-lab/client:renewal-qualification .
docker build -f Dockerfile.witness -t hsm-lab/witness:renewal-qualification .
python3 -m unittest discover -s tests -p 'test_tls_rotation.py' -v
python3 tests/qualify_tls_rotation.py \
  --hsm-image hsm-lab/server:renewal-qualification \
  --client-image hsm-lab/client:renewal-qualification \
  --witness-image hsm-lab/witness:renewal-qualification \
  --output outputs/tls-rotation-qualification.json
```

See [P1 qualification image preparation](p1-witness-recovery.html#run-the-disposable-kubernetes-qualification) and [engine-free witness builds](witness-recovery.html#build-the-recovery-tools) for architecture and preservation considerations. Already reviewed compatible images can instead be selected explicitly through the three image options; their exact runtime IDs are recorded. CI passes its freshly built images. The output path must be new, so earlier failed evidence is retained. The wrapper never accepts a working context, custody archive or recovery key. It invokes the existing audit qualifier only against its newly created private cluster, then deletes that cluster. An explicit token-disabled service account avoids reliance on default-account admission timing.

Expected: `PASS`, the named positive/negative checks, `namespace_cleaned: true` in the nested qualification, `owned_cluster_cleaned: true`, and `default_context_preserved: true`. `live_enrollment_performed: false` refers to the working lab; a synthetic existing store is deliberately enrolled inside the fixture. The receipt retains image IDs, source hashes and bounded failure categories, with no secret material. A nonzero result is failure evidence, not authorization to weaken certificate validation or reset the live witness.

## Operator: renew a witness leaf

Before a separately authorized real maintenance window:

1. Preserve the original CA trust, witness public signing pin/stream, fresh signed checkpoint, current verified journal, compatible rollback software and recovery material. Recheck collector access and expiry. Do not use the live stream for a parallel strict-recovery rehearsal.
2. Obtain a replacement server certificate/key from the intended issuer. Validate key match, strict chain, server-auth purpose, current validity and all intended service DNS/IP SANs. The fixture checks both service name `witness` and an actual TLS connection to `127.0.0.1`; a real deployment must check its own names. Reject unknown issuers, expired certificates, wrong names, CA-as-server certificates and mismatched keys before publication.
3. Stage the leaf/key privately. Updating a Kubernetes Secret does **not** prove that the running witness loaded it. If interrupted before restart, the existing valid leaf continues serving. Do not remove its trust or claim renewal complete.
4. Stop critical writers for the reviewed maintenance boundary, restart only the witness under its existing PVC and signing identity, and reconnect owned tunnels. A witness outage must keep critical HSM operations denied. This profile includes the existing actual witness-outage denial and recovery tests; it does not promise uninterrupted service during renewal.
5. Verify the served new leaf fingerprint through original CA/name validation, then verify a fresh signed head against the original signing pin and previous checkpoint. Resume protected signing and independently verify the resulting full journal. Verify collector catch-up using its existing custody directory.
6. If rollback is needed, only a still-valid trusted old leaf/key is eligible. Rolling back TLS never rolls back the witness database or stream. An expired old certificate is not a safe rollback target.

No original issuer key or existing lab certificate is used to issue the fixture certificates. The issuer private key stays on the synthetic host; the fixture witness receives only its leaf/key and existing synthetic signing identity. Kubernetes administrators remain trusted.

## Operator: rotate the collector credential

Use the [management credential lifecycle](credentials.html). The collector receives an individual finite **auditor** credential, separate from token PINs, witness writer/signing secrets, and human administrator access.

```sh
bin/hsmctl --url "$HSM_URL" --token-file "$CURRENT_COLLECTOR_CREDENTIAL" \
  credential rotate --ttl 720h --output "$NEW_COLLECTOR_CREDENTIAL"
bin/hsmctl --url "$HSM_URL" --token-file "$NEW_COLLECTOR_CREDENTIAL" \
  credential status
```

The output must be a new private path. The CLI saves before activation; failed saving leaves old active access intact. If activation's response is lost, retain both files and resume with `credential activate --output "$NEW_COLLECTOR_CREDENTIAL"`. Do not issue endless replacements or delete the saved pending issue metadata while its outcome is uncertain.

After activation, old access is rejected. Atomically publish the verified new credential at the collector's existing private credential-file path (same filesystem, mode `0600`, flush before rename), or deliberately stop/reconfigure/restart the collector. Keep the custody directory and independent witness pin. The running collector reloads its private configuration and credential on subsequent cycles; invalid access produces `source_authentication` and failed readiness until replacement is usable. Activation and local publication are separate steps, so a short authentication gap is possible. This is not overlapping-token rotation.

For expired or revoked access, use a separately authorized administrator and `credential recover --name NAME --ttl 720h --output NEW_PRIVATE_FILE`, verify activation, then publish the replacement. Recovering an archived credential file does not revive old authority. Never repair a collector by giving it a human administrator credential or changing its role.

If a selected supervision profile references a changed configuration/digest, follow the explicit stop/review/reselection procedure in [startup supervision](supervision-preflight.html); never silently retarget a running supervisor. This qualification starts no working collector and selects no working dependency profile.

## Developer verification and failure cases

The isolated run verifies:

- New leaf/key under unchanged CA, actual served fingerprint, original signing pin/stream and continuous signed history.
- Invalid candidate rejection before Secret publication; interrupted publication, controlled restart, still-valid leaf rollback and resumed renewal.
- Failed private saving, unactivated issue rejection, old access validity before activation, replay-safe activation, old access rejection afterward and collector failure/recovery around atomic replacement.
- Real wall-clock expiry, explicit revocation, authorized recovery, retained auditor-only permissions, continued protected native signing and catch-up in the same custody directory.
- Independent journal verification through prior checkpoints, lifecycle audit with no fixture PIN/credential values, all fixture PVC identities preserved before cleanup, and removal of only owned resources.

The five focused host tests additionally reject a foreign issuer and prove interrupted atomic replacement preserves the old credential and does not overwrite an existing staged file. They use real certificates and filesystem behavior. Source metadata observed in the disposable run is not a mocked identity server.

## Evidence and remaining gates

The local receipt and CI result qualify only their recorded source/image/environment and cases. Read [activation readiness](activation-plan.html), [off-device custody](offdevice-custody.html), and [continuous retention](audit-retention.html) before a real maintenance decision. Off-device copied-media recovery, actual renewal of staged working credentials/certificates and live enrollment are not performed here.

Keep existing frozen recovery packs immutable. A renewed certificate or rotated service credential requires a **new** compatible recovery/configuration pack and independently retained inventory anchor; do not edit an old pack or replace its trusted digest just to silence a mismatch. Retain the old pack as dated evidence with its original recovery point and expiry limits.


The retained [initial local failure](assets/tls-rotation-first-failure.json) stopped in the qualification fixture because it read the credential issue identifier as `id` instead of the API's `issue_id`. The fixture was corrected; both the failed run's namespace and private cluster were removed. It is not a product authentication failure. Host certificate-fixture generation also uses explicit past validity dates instead of nonportable negative `-days`, with real expired-certificate rejection checked on the intended host.


The [final local ARM64 receipt](assets/tls-rotation-qualification.json) records **29 passing acceptance groups**, unchanged qualification sources throughout the run, namespace/private-cluster cleanup and preservation of the default Kubernetes context. It uses the explicitly recorded retained server/client/witness images and current host verifier/collector tools; it is pre-commit environment evidence. CI rebuilds the runtime images from its exact commit and repeats this profile.

The separate [working continuity receipt](assets/tls-rotation-working-continuity.json) compares read-only source/witness specifications, original pod/PVC identities and restart counts, token/identity/policy/fault/PIN-reminder metadata, and local audit mode before and after the final rehearsal. All match. The same stable comparison also matched the observation taken earlier in development. Ordinary authenticated metadata reads may advance local audit observations. This check does not individually exercise every working private key or inspect any original PIN/credential value. **124 Python tests**, Go race/static checks, generated gateway/API references and **64-page** documentation validation also passed; the guide and search result were inspected in the browser.
