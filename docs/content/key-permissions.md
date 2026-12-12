Blurb: Provision trusted logical signing keys, grant finite application access, verify RSA and ML-DSA, and rehearse full recovery in a fresh P2 partition.

<span class="status implemented">IMPLEMENTED · EXPERIMENTAL P2</span>

## Scope and boundary

P2 `sign-only-v1` is an opt-in profile for **fresh private P1 stores**. It supports managed RSA-2048 with SHA-256 PKCS#1 signatures and ML-DSA-65. It adds per-key ownership, finite sign grants, metadata discovery, retirement, audit attribution and complete cold recovery. It does not migrate or enroll existing keys. The original working lab retains its existing access model.

This bounded prototype is not general per-key authorization for every algorithm. EC, AES, HMAC, KEM, import/export, arbitrary generation, copy, derivation, wrapping, attribute changes and physical deletion are denied in this profile. The legacy lab retains its separately qualified algorithms, including ML-KEM. Go and Java P2 integration are not yet qualified; the native Python RSA/ML-DSA path is the current evidence boundary.

## Identities and authorization

| Value | Purpose |
| --- | --- |
| Logical key ID | Server-generated durable identity for management and audit |
| Engine object reference | Immutable store-assigned file-object identity, bound privately to the registry |
| `CKA_ID`, `CKA_LABEL` | Discovery selectors; neither is authority |
| Owner | Individual identity incarnation, not a reusable username alone |
| Sign grant | One logical key and assigned endpoint, bound to the recipient's identity and current authority generations |
| Token PIN | PKCS#11 login, separate from management roles, membership and grants |

An application needs active partition membership, assignment, admission **and** a current per-key sign grant. Knowing a token PIN does not reveal unrelated objects. A key owner or administrator can grant, revoke or retire a key. Security officers/administrators provision managed keys for active operating owners. Auditors see metadata and evidence without signing privileges. Sharing signing access does not give the recipient permission to administer that key.

Grants last 1–86400 seconds, capped by current membership, assignment and credential expiry. A sign grant may be staged before admission; native use still requires a current admission grant. Renewal increments their generation. Revocation, expiry, retirement and changed membership/assignment/credential authority deny use. An initialized signing operation captures the grant epoch; revoke/reissue cannot revive it. Close and reopen the session, then initialize a new operation after access is explicitly restored. A denied finalization does not cancel the backend operation. A completed operation cannot be undone by later revocation.

Application socket mounts remain deployment-issued bearer capabilities. Every process with a mount can act as its assigned application. Kubernetes, Docker and host administrators remain trusted. This does not introduce an authenticated remote native endpoint or make the service safe to publish publicly.

## Operator: create a fresh P2 deployment

Follow [P1 prerequisites](partitions.html), choosing a **new** namespace:

```sh
P1_CONTEXT=kind-agent-platform
P1_NAMESPACE=hsm-p1-key-demo
python3 scripts/partition_lab.py --namespace "$P1_NAMESPACE" --key-policy > /tmp/hsm-p2-demo.json
kubectl --context "$P1_CONTEXT" create -f /tmp/hsm-p2-demo.json
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" rollout status deployment/hsm-p1-alpha --timeout=120s
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" port-forward --address 127.0.0.1 service/hsm-p1-alpha 18084:8080
```

Build/load current images first if needed. The renderer provisions separate alpha/beta stores; these examples use alpha. Do not set `HSM_KEY_POLICY` on an existing engine store. Initial enablement refuses nonempty token storage. The persisted setting subsequently requires the same mode at startup; removing the environment flag cannot silently restore legacy access.

Use [private credential saving](partitions.html#operator-save-prototype-access-privately), [individual onboarding](onboarding.html), then [membership and endpoint assignment](partition-membership.html). Provision a token before admitting the application. In the examples below, `P2_ADMIN` is the private administrator credential file, `P2_OWNER` the owner's credential file, and `P2_URL=http://127.0.0.1:18084`. The owner `application-owner` has active membership; `signer` is assigned and admitted to that owner. Use your actual individual administrator name when granting its membership.

Check the selected instance explicitly:

```sh
bin/hsmctl --url "$P2_URL" --token-file "$P2_ADMIN" request GET /api/v1/key-policy
```

Expected: `enabled: true`, `mode: sign-only-v1`, `experimental: true`. The ordinary working lab returns `enabled: false`.

## Provision and grant a signing key

Open **Per-key access** in the partition console. A security role can choose an initialized token, active individual owner, label and RSA-2048 or ML-DSA-65. Enter the token PIN only when requested. The console clears PIN fields after submission. Record the returned logical ID, object selector and public fingerprint.

The equivalent API is `POST /api/v1/key-policy/keys`, with `token`, `pin`, `owner`, `algorithm` (`RSA` or `ML-DSA`) and `label`. Supply this JSON through a private owner-only file or stdin; never place a PIN or management credential in command arguments/history. Sensitive, non-extractable, non-modifiable, non-copyable, non-destroyable attributes are enforced on generated keys. Failed/uncertain provisioning remains pending and quarantined; inspect evidence before retrying rather than assuming nothing was generated.

Set `P2_KEY` to the returned logical ID; it is metadata:

```sh
printf '%s\n' '{"ttl_seconds":900}' | bin/hsmctl --url "$P2_URL" --token-file "$P2_OWNER" request PUT "/api/v1/key-policy/keys/$P2_KEY/grants/signer" -
bin/hsmctl --url "$P2_URL" --token-file "$P2_OWNER" request GET /api/v1/key-policy/keys
bin/hsmctl --url "$P2_URL" --token-file "$P2_OWNER" request GET "/api/v1/key-policy/keys/$P2_KEY/grants"
```

Expected: an active sign grant with application, recipient, expiry and generation; visible logical-key metadata. Select a key in the console to inspect grants, renew/revoke them, or retire the key after typing its logical ID. A recipient can see a shared key but cannot administer it.

## Developer: independently verify the first operation

The runnable example `examples/key-policy/sign.py` reads JSON `{ "token": "serial", "pin": "private value", "object_id": "selector" }` from stdin and uses configurable `PKCS11_MODULE` (default `/opt/p11-kit-client.so`). Prepare an owner-only connection file outside the checkout using your private editor. Do not include the management credential. The selector is the returned `object_id`, not the logical ID.

For a trusted operator running inside the disposable client container:

```sh
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" exec -i deployment/hsm-p1-alpha -c client -- python3 /opt/examples/key-policy/sign.py < "$P2_CONNECTION_FILE"
```

Expected: `PASS RSA signature verified independently; modified message rejected.` Signing runs through p11-kit and the policy gateway; verification uses Python cryptography outside the HSM. No private key is extracted. For ML-DSA-65, the qualification client reconstructs public DER and invokes OpenSSL `pkeyutl -verify -rawin` independently; it also exercises the actual native sign interface. Use the [PQC guide](pqc.html) for public-key encoding, while respecting P2's restricted parameter set.

To verify the whole guide's bounded profile on disposable storage:

```sh
python3 tests/qualify_keys.py --context "$P1_CONTEXT"
```

The test creates its own credentials/PINs privately and namespaces, then cleans them up. Its JSON result is `outputs/p2-qualification.json`. It tests independent RSA/ML-DSA verification, unrelated-object hiding, native lifecycle denials, expiry, grant sharing, retirement, initialized-operation revocation, pod restart, logical audit, and complete cold recovery. The working namespace and credentials are not inputs.

## Revoke, retire and recover

```sh
bin/hsmctl --url "$P2_URL" --token-file "$P2_OWNER" request DELETE "/api/v1/key-policy/keys/$P2_KEY/grants/signer"
```

Expected: further discovery/signing is denied. A stale handle is insufficient. An operation initialized before revocation must fail; granting again requires closing/reopening the session and a new initialization. Expiry produces the same absence of authority. Inspect **Audit trail** or `GET /api/v1/audit`: per-key records include `logical_key_id`; PINs, credentials, plaintext and raw templates are excluded.

`DELETE /api/v1/key-policy/keys/{id}` retires the logical key and blocks use while **preserving physical objects**. Retirement is not erasure. There is no reactivation endpoint. Token reset is blocked for tokens with registered keys, including retired/pending records. Token-only backup and restore return HTTP 403; use [complete platform recovery](platform-recovery.html) so the registry and objects stay together.

Full cold recovery preserves logical IDs, public fingerprints, engine bindings and retirement state. It restores into new storage and revokes archived credentials, memberships, assignments, admission and key grants. Recover individual credentials, renew the same custody identity's membership/assignment, admit the endpoint, then explicitly regrant signing. Changing an endpoint's owner is still forbidden. Keep recovery credentials outside the archive and never replace live storage to test recovery.

The separate [P2 witnessed recovery profile](p2-witness-recovery.html) binds this same registry to an original signed stream and version-3 reviewed enrollment plan. Its format-2 archive and complete current journal preserve post-snapshot signing attribution, fence the old writer and revoke every archived grant. A newer archive is required if a logical key was created or retired after the selected snapshot. The local-only recovery procedure above and this witnessed procedure have separate evidence and cutover boundaries.

## Implementation and remaining qualification

The pinned SoftHSM backend lacks `CKA_UNIQUE_ID`. A narrow, read-only **vendor metadata extension** `file-object-ref-v1` exposes its persistent `ObjectFile` filename to the trusted gateway. Its attribute is `CKA_VENDOR_DEFINED + 0x48534d01`; it is not a standard unique-ID implementation. Session/database objects cannot supply this binding and fail closed. The gateway resolves handles to this reference internally; client labels and selectors never create registry authority. The extension changes no cryptographic primitive or token-file format. `/api/v1/status` advertises it separately from the pinned engine-source version.

Every exposed function/table entry remains gateway-owned. This profile allows transport/session/login/discovery, authorized metadata reads and the two signing mechanisms. Application lifecycle operations and unsupported functions fail closed. Generic import/extractability lab toggles cannot grant P2 permissions. No direct engine fallback is available to client containers.

Next gates: independent review, Go/Java P2 workflows, more algorithms/permissions, sustained/target-environment load qualification and a separately approved migration path. The historical P1 load report is not P2 performance evidence. This release does not activate P2 in the working lab.

## Troubleshooting and cleanup

| Symptom | Check |
| --- | --- |
| HTTP 403 on data routes | Current partition membership and management role |
| Empty native discovery | Current admission, per-key grant, token serial and user login |
| `CKR_ACTION_PROHIBITED` (`0x1b`) | Grant expiry/generation, retirement or operation outside sign-only profile |
| Mechanism unavailable | P2 exposes only SHA-256 RSA PKCS#1 and ML-DSA; policy must also allow them |
| Pending key | Inspect audit and quarantine evidence; no automatic enrollment/activation shortcut |
| Startup refuses mode | Restore required P2 setting; do not remove the policy flag or reuse existing storage |

Stop your prototype port-forward with Ctrl-C. Remove only the disposable namespace you selected:

```sh
kubectl --context "$P1_CONTEXT" delete namespace "$P1_NAMESPACE"
```


## Concurrent permission qualification

The [bounded P2 load/failure profile](p2-load-qualification.html) adds 1/8/32-client signing, per-key revocation/expiry/reissue/retirement, same-endpoint and peer-endpoint continuity, stale-handle denials and global outage/restart checks. Its resource envelope and evidence are separate from P1. Broader algorithms, Go/Java P2 integration, independent review and production migration remain open.


P1's [partitioned witnessed recovery](p1-witness-recovery.html) has its own evidence. The separate [P2 witnessed recovery](p2-witness-recovery.html) requires a reviewed version-3 key-policy binding, exact complete schema/mode, current original witness and complete journal. A partial/unbound P2 schema is still refused. Its local qualification covers RSA/ML-DSA keys, per-key audit attribution, revoked archived grants and fresh owner admission; it does not combine with LMS/XMSS.
