Blurb: Use bounded LMS/HSS and XMSS profiles with witnessed, non-reusable signing indices and strict recovery.

## Scope and availability

<span class="status implemented">IMPLEMENTED AND LOCALLY TESTED · OPT-IN PROFILE</span>

This is an **opt-in unpartitioned witnessed profile**, using pinned Botan 3.14.1 for the cryptographic primitives. Default local-audit deployments, including the preserved working lab, do not expose these mechanisms. Enabling an algorithm in policy alone does not activate its backend. P1/P2 combinations, multilevel HSS, XMSS-MT and other parameter sets remain unsupported by this profile.

| Algorithm | Qualified parameter contract | Maximum signatures per key | PKCS#11 generation / signing |
| --- | --- | --- | --- |
| LMS through HSS level 1 | SHA256-M32-H5-W8; LMS type 5, LMOTS type 4 | 32 | `CKM_HSS_KEY_PAIR_GEN` / `CKM_HSS`, `0x4032` / `0x4033` |
| XMSS | XMSS-SHA2_10_256; parameter-set identifier 1 | 1024 | `CKM_XMSS_KEY_PAIR_GEN` / `CKM_XMSS`, `0x4034` / `0x4036` |

The interface supports generated **token** key pairs and single-part `C_Sign` / `C_Verify`. Message-signing APIs, multipart signing, session keys, private import, copying, wrapping and private-value export are outside the supported contract. Applications supply the protocol's intended data; the mechanisms add no separate application prehash. Required hashing inside LMS/XMSS remains the library's responsibility. Mechanism discovery reports zero minimum/maximum key-size fields for these parameterized schemes; use the parameter contract above.

The management API uses algorithm names `LMS` and `XMSS`, with `parameter_set` respectively `SHA256-M32-H5-W8` and `XMSS-SHA2_10_256`. Omit `bits`; `extractable: true` is rejected. HSS uses `CKK_HSS` (`0x46`), XMSS uses `CKK_XMSS` (`0x47`). Readable probe names identify this bounded implementation, not every parameter set in a standard.

## Why signing state is different

A signing leaf is a one-time resource. Reusing it for another signature can compromise the scheme. A successful retry must consume a **new** index. Saving only a private-key snapshot, restoring a local counter, or resetting the counter on process restart is unsafe.

The logical private key consists of encrypted immutable key material in the private token store and its signing-index history in the management store's independently witnessed journal. A canonical public-key fingerprint and token serial bind them together. Clients cannot set an index. The backend receives a short-lived private capability for the already authorized gateway call; the private index service is neither a REST endpoint nor a client-mounted socket.

For each real signature, the authority verifies the original witness, derives the next index from ordered journal reservations, persists the reservation with full-sync SQLite, and receives the witness acknowledgement **before** allowing the library to sign. Pending reservations count as spent. A lost reply, backend failure, audit-completion failure or process crash cannot put that index back into the pool. Normal parent operation outcomes remain audited separately; a consumed index does not prove that a signature reached an application.

The library is instantiated at exactly the reserved index. Its process-wide index bound and the produced signature's encoded index must agree with the reservation. No library-selected substitute index is accepted. Length queries, short output buffers, invalid handles, forbidden parameters and verification operations do not reserve a leaf. Native multi-process requests share the same witnessed authority.

## Configure a disposable profile

The runnable qualifier below creates its own private-kubeconfig kind cluster, namespace, synthetic issuer/witness identities, credentials, PINs and new PVCs. It enrolls only its synthetic existing store, then enables `HSM_STATEFUL=stateful-hbs-v1` with that store's original `HSM_AUDIT_WITNESS_CONFIG`. Four mechanisms are explicitly added to its policy. It never accepts a working context, custody archive or recovery key.

For a separately reviewed deployment, use that same explicit mode with an unpartitioned witnessed store, a current independently pinned authority, compatible images/tools and the appropriate mechanism policy. Startup performs a writable-authority admission. A bound store refuses an omitted or different profile. A local-audit store cannot be converted by merely setting environment variables; [enrollment](audit-adoption.html) remains its own reviewed operation. Do not apply these flags to the working lab during a rehearsal.

Generate fresh qualified images without replacing working or retained-backup tags:

```sh
. deploy/versions.env
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" \
  --target hsm -t hsm-lab/server:stateful-qualification .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" \
  --target client -t hsm-lab/client:stateful-qualification .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" \
  --target witness -t hsm-lab/witness:stateful-qualification .
python3 tests/qualify_stateful.py --output outputs/stateful-qualification.json
```

Prerequisites: Docker, kind, kubectl, Go, Python 3.11+, OpenSSL and sufficient space for a disposable cluster. The node image is the explicit `--node-image` option, defaulting to `kindest/node:v1.36.1`. Image options allow reviewed compatible builds; their runtime identities are recorded. Use a new output path so failed evidence is retained. Expected: a passing receipt, owned namespace/cluster cleanup, default-context preservation and unchanged qualification sources throughout execution. These checks establish the named software-lab scope, not independent remote operation or hardware equivalence.

## Developer: first native operation

Inside the disposable client with only its gateway socket, select an exact token serial and enter its normal-user PIN privately:

```sh
python3 /opt/examples/stateful/demo.py --token "$TOKEN_SERIAL" --algorithm LMS
python3 /opt/examples/stateful/demo.py --token "$TOKEN_SERIAL" --algorithm XMSS
```

The example accepts a configurable `--module` for migration exercises and an optional owner-only `--pin-file`. It creates a persistent key pair, signs through the selected PKCS#11 module, verifies the signature, and prints its journal authority identity, public fingerprint, immutable object selector, signature index and remaining budget. It never prints the PIN, seed or private-key value. Each invocation creates a new key; use the existing object's ID and public identity for subsequent operations. Never persist a session/object handle.

For native HSS generation, put `CKA_HSS_LEVELS=1`, `CKA_HSS_LMS_TYPES=[5]` and `CKA_HSS_LMOTS_TYPES=[4]` in the **private** template. For XMSS put `CKA_PARAMETER_SET=1` in the public template. Both templates must request token objects; private keys must be private, sensitive and non-extractable. Copyable/modifiable flags are fixed false. No mechanism parameters are accepted. The RPC transport preserves supplied mechanism-parameter bytes so the server can reject invalid requests. In the pinned p11-kit transport, a malformed short integer-attribute width fails decoding with `CKR_DEVICE_ERROR` before the gateway receives it; well-formed but inconsistent key types/classes fail with the corresponding template/attribute error. Neither path creates a key or consumes a signing leaf.

## Developer: management creation and inspection

Use the existing authenticated `POST /api/v1/tokens/{serial}/keys` endpoint with a private request file containing the token PIN. The management credential and token PIN remain separate. For example, create that file interactively, keeping secret values out of command arguments:

```sh
export HBS_KEY_REQUEST=/private/approved-new-directory/lms-key-request.json
python3 - <<'PY'
import getpass, json, os
fd = os.open(os.environ['HBS_KEY_REQUEST'], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as output:
    json.dump({'algorithm': 'LMS', 'parameter_set': 'SHA256-M32-H5-W8',
               'label': 'lms-example', 'pin': getpass.getpass('Token user PIN: ')}, output)
PY
bin/hsmctl --url "$HSM_URL" --token-file "$MANAGEMENT_CREDENTIAL_FILE" \
  request POST "/api/v1/tokens/$TOKEN_SERIAL/keys" "$HBS_KEY_REQUEST"
```

Use `XMSS` / `XMSS-SHA2_10_256` for the other profile. Existing role checks apply. An auditor does not receive a token PIN or cryptographic privilege through metadata access.

Authenticated key inventory reports `algorithm`, `parameter_set`, protected attributes and `remaining_signatures`. The last field counts **permitted future operations**, including reservations burned by uncertain failures. `CKA_HSS_KEYS_REMAINING` provides the HSS private-key count. The read-only vendor attribute `0xc8534d02` provides the profile's remaining budget for either public/private key. A witness/policy outage makes verified metadata unavailable; it does not fabricate a healthy count.

For an existing key, use `examples/stateful/use.py --token "$TOKEN_SERIAL" --algorithm LMS --id "$OBJECT_ID"`. It signs once through the gateway, verifies with the independent reference implementation, and reports the spent index and new budget. It accepts `--module` and private PIN input. The [rotation lab](lab-stateful-rotation.html) uses this example for both algorithms and checks the API/console notices.

Keep the request file under existing private PIN custody and remove it through the approved cleanup procedure when no longer needed. Do not add it to Git, a ticket, a backup payload folder or an example transcript.

## Operator: exhaustion, retirement and rotation

Monitor remaining capacity and prepare a replacement key before exhaustion. Rotation generates a **different** key pair and public identity; move certificate/application trust to that replacement through the applicable protocol. It never resets the old index. A retired/exhausted key cannot sign. Destruction records a witnessed retirement before deleting the private object; a later old snapshot does not restore its signing permission.

`GET /api/v1/stateful/budgets` returns the verified public identity, token, algorithm, remaining count, next index and state (`healthy`, `warning`, `critical`, `exhausted` or `retired`). The API and console refresh without a token PIN, so they show **journal registrations**, including any object whose creation later failed. Check real object presence and label through PIN-protected inventory. Reads do not spend an index. The default warning/critical thresholds are LMS **8/4** and XMSS **128/64** remaining signatures. An administrator can set bounded thresholds through `PUT /api/v1/stateful/budgets/policy`; auditors can only read. These notices never rotate a key or change its counter. A witness outage returns an error instead of a stale healthy value. Console notices require an open session; no OS notification is scheduled.

Follow [the hands-on rotation lab](lab-stateful-rotation.html) and `examples/stateful/rotate.py` to create and independently verify a replacement, test that old application trust rejects its signature, cut over the consuming application, then retire the old object through the existing confirmed management workflow. The example leaves the old key intact until the operator completes that cutover. If a signing result is uncertain, inspect the journal and accept that the index may have been spent.

Stateful keys remain sensitive, non-extractable, non-copyable and immutable even under an explicit lab import/extract policy. Initialized tokens with stateful registration history cannot be reinitialized: provision a new token instead. Clearing a PIN lockout or changing a PIN must not clear signing history. Administrative recovery does not grant an index-reset API.

## Operator: recover the source safely

Use [complete platform recovery](platform-recovery.html), not token-only export/restore or a copy of live database/WAL files. Token-only backup and restore are disabled in the stateful profile. Required material is:

1. A compatible age-encrypted **format-2** platform archive with `stateful_profile: stateful-hbs-v1`, its independently trusted receipt and witnessed ciphertext publication.
2. The separately held recovery identity and required token PIN knowledge.
3. The **surviving current original witness**, with its original TLS trust, signing pin and stream.
4. The complete independently retained journal through that witness's freshly verified head, including reservations and retirements after the snapshot.

Validation happens in new staging storage. The restore replays verified reservation history, invalidates archived management access and native admissions, and activates only after the normal witnessed recovery gates. Original token PIN state comes from the snapshot. The resumed key uses the next authoritative index, including skipped/unreturned indices. A successful strict recovery extends the original stream and fences the older writer; it is a deliberate cutover, never a parallel rehearsal against a live production stream.

Missing journal tails, wrong witnesses, incompatible profiles, corrupt archives and stale writer histories fail. Metadata cannot reconstruct private keys created or PIN changes made after the snapshot. Rehearse with independent synthetic streams and PVCs; do not exercise these failure cases against the working lab.

## Authority loss and coordinated rollback

An old source and an old witness restored together cannot prove that later signatures never existed. A fresh nonce proves a fresh observation of that endpoint; it does **not** prove that the endpoint's database was never rolled back.

`hsm-witness recover` therefore publishes a persistent `observer-only-recovery.flag` alongside the exact validated private state files. Relocation must preserve it. A recovered witness rejects every commit even if `serve` omits `--observer-only`; a malformed fence rejects startup. Its identity, checkpoint history and TLS configuration can be inspected without admitting new signatures. Do not remove the fence, edit the database or reset a stream to resume an old signing key.

If current authority/high-water freshness is lost, old stateful keys are **not admitted for further signing**. Replace them in a fresh reviewed signing domain and update the application's public-key/certificate trust. Recovering bytes for inspection is not authorization to resume one-time-key use. This release does not qualify writable witness resurrection, replicated stateful authority or recovery from a coordinated rollback of every independently trusted record.

## Troubleshooting and assurance limits

| Observation | Response |
| --- | --- |
| No HSS/XMSS in mechanism discovery | Check the selected image, explicit witnessed profile and policy; never bypass the gateway |
| `CKR_KEY_EXHAUSTED` | Stop using that key; it is exhausted or retired, and needs a new key/public identity |
| `CKR_DEVICE_ERROR` / authority unavailable | Preserve source/journal evidence; restore the original trusted connection, not a local counter fallback |
| Invalid parameter / private import / copy / attribute denial | Use the exact bounded template; these restrictions apply even in permissive lab policies |
| Old snapshot or writer rejected | Use complete-journal strict recovery with the surviving current authority; never erase continuity checks |
| Recovered witness cannot commit | Expected persistent inspection fence; authority loss does not authorize old-key reuse |

Host, Docker and Kubernetes administrators remain trusted. Same-laptop namespaces model separation but cannot protect against their shared administrator or total laptop loss. Physical tamper protection, hardware monotonic counters/entropy, forensic zeroization, production promotion and FIPS validation are not provided by this software profile. NIST's protected-module requirements are not satisfied merely by implementing its algorithm parameters.

The existing witness authentication/TLS and X25519 age backups are classical. LMS/XMSS support does not make the control plane or recovery encryption fully post-quantum secure. Independent remote acceptance and off-device recovery custody remain explicit gates.

## Evidence

| Check | Local result and retained evidence |
| --- | --- |
| Native/API signing and strict full recovery | [32 groups passed](assets/stateful-qualification.json) on Linux ARM64, including three rounds of three concurrent native clients per algorithm, LMS exhaustion, deterministic crash burn, source-journal loss, post-snapshot advancement, retirement and unsafe-restore rejection |
| Budget warning and planned rotation | [36-group local qualification](assets/stateful-operations-qualification.json) includes administrator threshold validation, auditor/operator reads, independent `use.py` and `rotate.py` runs for both algorithms, wrong-trust rejection, old-key retirement, outage refusal and post-recovery budget/identity continuity |
| Console browser check | [Synthetic fixture receipt](assets/stateful-operations-browser.json) covers login, overview notice, three key states, threshold form, rotation guide link and 390px layout; the real API and cryptography are covered by the disposable Kubernetes receipt above |
| Private primitive boundaries | [Both algorithms passed](assets/stateful-primitive-boundaries.json): repeated-index/fork refusal, last leaf, exhaustion and negative verification in an empty network-disabled container |
| Recovered witness without a CLI read-only flag | [9 groups passed](assets/stateful-witness-fence.json), including commit denial and persistent-PVC restart |
| Original TLS/service recovery with the persistent fence | [13 groups passed](assets/stateful-witness-config-fence.json), using synthetic original trust and configuration |
| Working-lab preservation | [Current read-only status receipt](assets/stateful-operations-working-preservation.json) confirms ready local audit and the same source PVC UID after the operations rehearsal; the [earlier full continuity digest](assets/stateful-working-continuity.json) covers pod, token and authority metadata |
| Existing P1 recovery with the new images | [7 groups passed](assets/stateful-p1-regression.json), including original authenticated witness readiness after both outage exercises; P1 and stateful signing remain separate profiles |
| Auxiliary readiness image compatibility | [Experimental provider/native EC qualification passed](assets/stateful-readiness-regression.json) after including the updated engine dependencies; approved mode remains blocked and unvalidated |
| Supporting regression | Full Go race suite and vet; 124 Python tests; 66 generated documentation pages with link/anchor/search checks; browser navigation, error-code search and responsive layout checks |

The [development-failure record](assets/stateful-development-failures.json) retains earlier policy/fixture, concurrent-library ordering and malformed-RPC expectation failures plus their corrections. The [bounded source-review record](assets/stateful-review.json) describes coverage and the unavailable native workbench; it is not a third-party audit. The [CI workflow](https://github.com/fkadusei/pkcs11-soft-hsm/actions/workflows/check.yml) rebuilds the exact pushed source and reruns the new profile alongside the existing suites. Require that commit's full workflow to pass before release.

Qualification combines the real management API and socket-only native clients with independent verification-only builds of the RFC XMSS reference and Cisco HSS/LMS reference implementations. Production signing uses pinned Botan, not those reference signers. Receipts identify source/runtime images, named functional/failure checks, cleanup and preservation boundaries. Go tests separately exercise concurrent reservations, real TLS witness lost acknowledgements, outages, retirement, policy denial and stale-writer fencing. The private primitive adapter has a separate network-disabled synthetic test for both algorithms: query behavior, exact wire indices, prior-index rejection, signing refusal after fork, the final permitted leaf, exhaustion and modified-message rejection. It supplies explicit test indices only inside that empty container; applications never receive such an interface. The recovered-witness profile verifies persistent commit denial and restart behavior on fresh storage. Final receipts and CI results define the tested scope.

Primary references: [Botan key/state interfaces](https://botan.randombit.net/handbook/api_ref/pubkey.html), [PKCS#11 3.2](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.pdf), [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final), [RFC 8554](https://www.rfc-editor.org/rfc/rfc8554.html), [RFC 8391](https://www.rfc-editor.org/rfc/rfc8391.html), and [RFC 10033 state/backup guidance](https://www.rfc-editor.org/rfc/rfc10033.html).
