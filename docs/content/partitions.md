Blurb: Try the P1 registered-worker prototype in two private Kubernetes partitions, without migrating the working lab.

<span class="status implemented">IMPLEMENTED · EXPERIMENTAL P1 PROTOTYPE</span>

## Scope and prerequisites

This opt-in prototype gives each partition its own HSM container, PVC, engine configuration, management database and administrator domain. Within a partition, an administrator admits a registered application worker for a bounded lifetime. The native policy gateway checks its server-issued admission capability, live process group, partition and current registry generation for every call. Client-supplied environment names do not assign authority. Audit identifies partition, application and grant generation.

This is an early P1 feasibility result, not completed production P1. Identities and explicit membership leases are local to each partition's private authority database. [Partition-local memberships and console controls](partition-membership.html) are now implemented. There is no central cross-partition membership service. An application socket mount is a deployment-issued bearer capability: every process sharing that mount can act as that application. Workers inside one HSM container are trusted and share its UID; unrelated partitions use separate containers and storage. The base P1 profile does not enforce per-key ownership/sharing. A separate fresh-store [P2 sign-only profile](key-permissions.html) now adds that bounded functionality. Remote native authentication and workload identity remain planned. Platform administrators remain trusted.

Use a Linux Kubernetes cluster with the built local images. The renderer creates **alpha** and **beta** only in an explicitly named `hsm-p1-*` namespace. It never mounts the working `hsm-lab` PVC or uses its saved credential. Do not enable this mode on the working store as a migration shortcut.

## Operator: deploy empty partitions

From the checkout, choose the intended context explicitly:

```sh
P1_CONTEXT=kind-agent-platform
P1_NAMESPACE=hsm-p1-demo
./scripts/build-images.sh
kind load docker-image hsm-lab/server:local hsm-lab/client:local --name agent-platform
python3 scripts/partition_lab.py --namespace "$P1_NAMESPACE" > /tmp/hsm-p1-demo.json
kubectl --context "$P1_CONTEXT" create -f /tmp/hsm-p1-demo.json
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" rollout status deployment/hsm-p1-alpha --timeout=120s
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" rollout status deployment/hsm-p1-beta --timeout=120s
```

Use the matching kind cluster name if your context differs. Expected: two ready deployments with separate claims. `create` refuses an already existing namespace/resource rather than modifying an existing lab. Restricted containers run non-root, drop all capabilities, use read-only roots and receive no service-account token. Native clients mount only their application's socket volume, with no engine/store/private-policy mount. NetworkPolicy is defense in depth; CNI enforcement must be established separately before network exposure.

Open two terminals and keep these forwards running:

```sh
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" port-forward --address 127.0.0.1 service/hsm-p1-alpha 18084:8080
```

```sh
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" port-forward --address 127.0.0.1 service/hsm-p1-beta 18085:8080
```

The prototype consoles are at [alpha](http://localhost:18084/) and [beta](http://localhost:18085/). The working lab remains on port 8084. The same role rules apply, with identities local to each partition. A valid alpha administrator credential is unauthorized at beta.

## Operator: save prototype access privately

For these new, empty disposable instances only, save their independently generated bootstrap credentials without displaying them:

```sh
umask 077
P1_PRIVATE="$(mktemp -d "${TMPDIR:-/tmp}/hsm-p1-demo.XXXXXX")"
chmod 700 "$P1_PRIVATE"
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" exec deployment/hsm-p1-alpha -c hsm -- cat /data/bootstrap-admin.key > "$P1_PRIVATE/alpha.key"
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" exec deployment/hsm-p1-beta -c hsm -- cat /data/bootstrap-admin.key > "$P1_PRIVATE/beta.key"
chmod 600 "$P1_PRIVATE/alpha.key" "$P1_PRIVATE/beta.key"
make cli
bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request GET /api/v1/applications
```

Expected: `partition: alpha`, `experimental: true` and an empty `applications` list. The original lab's bootstrap remains retired; these files are unrelated. Do not call `labctl configure` with prototype credentials or replace the working profile. Long-lived instances must complete [individual onboarding](onboarding.html) before retiring their own bootstrap.

## Operator: provision before admission

First follow [explicit membership and individual application ownership](partition-membership.html#operator-sequence). The administrator needs membership for data operations, and the endpoint must be assigned to an active individual operating member before admission. A saved credential alone is insufficient.

Use the prototype console's token flow, or prompt for PINs without putting them in shell arguments:

```sh
python3 - <<'PY' | bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request POST /api/v1/tokens -
import getpass,json
print(json.dumps({'label':'alpha-training','pin':getpass.getpass('New user PIN: '),'so_pin':getpass.getpass('New SO PIN: ')}))
PY
```

Expected: a token serial. Save PINs in your approved secret store; they are distinct from the management credential. Token initialization/reset, backups, restores and gateway maintenance invalidate existing application grants. Provision first, then admit explicitly. Maintenance never automatically renews admission.

## Operator: admit, inspect and revoke

The assigned operating owner or partition administrator can admit/revoke applications, after an administrator establishes explicit membership and fixed endpoint custody. The name must match a preprovisioned application socket mount (`signer` in this renderer). The service never accepts an arbitrary filesystem path. Lifetimes are 1–86400 seconds.

```sh
printf '%s\n' '{"name":"signer","ttl_seconds":3600}' | bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request POST /api/v1/applications -
bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request GET /api/v1/applications
```

Expected: active grant, partition, assigned owner, generation, bounded expiry and the server-side socket path. No admission secret is returned. The controller supplies that secret only to its trusted worker. Re-admitting an active application returns a conflict; revoke first. Expired registrations can be replaced explicitly. Grant expiration rejects calls. The daemon now automatically retires idle expired/invalidated workers and reaps orphan descendants; see the [load/failure profile](p1-load-qualification.html). Retirement never renews authority.

```sh
bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request DELETE /api/v1/applications/signer
```

Expected: `revoked: true`, process group terminated and subsequent native access rejected. Re-admission issues a fresh capability/generation. Previously opened sessions and handles must be discarded. Restart revokes registrations in SQLite; it does not restore them from persisted PIDs. A partition-bound store refuses startup in legacy mode or with a different partition ID. There is no automatic broad-socket fallback.

## Developer: connect and verify a first operation

The normal module contract is unchanged inside the assigned client container:

```sh
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" exec deployment/hsm-p1-alpha -c client -- pkcs11-tool --module /opt/p11-kit-client.so --list-slots
```

After admission, expected: alpha's initialized token and spare slots, with no beta token. Before admission or after revocation, loading/initialization fails. A foreign serial, object ID or PIN does not select another store. Numeric slot/object handles are local to a session/process and can alias unrelated local objects; they never establish cross-partition authority.

The existing [Python, Go and Java integrations](developer.html) use this socket. Native PQC uses the qualified [Python 3.2 examples](pqc.html); Go/Java PQC bindings remain unqualified. Client environment variables such as `HSM_APPLICATION=beta` cannot change the controller-owned provider identity.

For a runnable first-operation proof on **disposable** state, this foundation test initializes a test token, admits the application after that maintenance, signs RSA data and verifies it independently:

```sh
kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" exec deployment/hsm-p1-alpha -c hsm -- cat /data/bootstrap-admin.key | kubectl --context "$P1_CONTEXT" -n "$P1_NAMESPACE" exec -i deployment/hsm-p1-alpha -c client -- env HSM_TEST_APPLICATION=signer python3 /opt/tests/qualify.py --foundation
```

Expected: gateway foundation acceptance passes, including non-extractability and process/session isolation. `HSM_TEST_APPLICATION` is a qualification harness option that uses its explicitly supplied disposable administrator credential to re-admit after maintenance. It is not a product renewal mechanism or authorization bypass. Do not give an application an administrator credential in a deployment.

## Developer: handle authority loss

Check PKCS#11 errors and discard sessions after revocation, expiry, maintenance or process restart. Do not reconnect to a broad legacy endpoint or fall back to software keys. Authorization is checked before delegation, again after injected latency, and on completion. A multipart operation initialized under an old grant cannot finish after revocation/expiry.

Already executing operations can have effects before authority is lost. A completion after authority loss is recorded with the actual engine outcome and a result-withheld reason; the client receives failure. Worker termination may leave an unresolved intent. Neither behavior proves cancellation or exactly-once execution. Inspect audit before retrying a mutation. All exposed legacy/3.x wrappers retain their normal gateway policy checks.

## Recovery and qualification

Partition backups include a persistent random partition UID in the encrypted manifest; friendly names such as alpha can recur in other deployments and do not establish recovery identity. Restore rejects foreign or unlabelled archives before live activation. [Complete platform recovery](platform-recovery.html) now restores the original authority/partition identity into fresh storage, with archived credentials and grants invalidated; merely reusing the friendly name is insufficient. A matching archive retains qualified keys and restrictive attributes; authority databases, grant generations, identities, audit and reminders remain outside the engine archive. Age encryption does not independently authenticate producer provenance against a holder who can construct a new valid archive. Recovery credentials remain separate.

Run the reproducible suite against a new disposable namespace:

```sh
make check
python3 tests/qualify_partitions.py --context "$P1_CONTEXT" --crypto-regression
```

It creates and deletes its own namespace; expected: partition acceptance groups plus the 11 classical and four PQC groups pass. Checks cover unknown/forged admission, process/generation binding, credential scope, foreign discovery/object IDs/PINs, invalid handles, expiry, mid-operation revocation, no broad fallback, audit secrecy/outage, real policy-socket outage, restart and partition-bound backups. Results go to ignored `outputs/partition-qualification.json` and regression logs. See [verification evidence](verification.html#p1-partition-prototype).

The full classical/PQC harness explicitly readmits after maintenance; separate negative tests prove readmission is required. Unit tests exercise process-ID reuse with a different capability/generation and closed-registry rejection. The later [bounded load/failure profile](p1-load-qualification.html) now measures 1/8/32 clients, cleanup, revocation and recovery under declared lab gates. It does not qualify sustained production load, hostile engine containers, CNI isolation or full P1 migration. Production budgets remain an adoption gate.

## Troubleshooting and cleanup

- **No native socket:** admit the preprovisioned application after token initialization or maintenance. Do not create a compatibility socket.
- **Conflict on admission:** inspect the grant, revoke it and explicitly admit again. A wrong application name cannot provision a new mount.
- **PKCS#11 failure after login:** check expiry, revocation, policy/audit health and audit outcomes before retrying. Knowing another partition's PIN is not membership.
- **Wrong backup partition:** select the matching partition and recovery artifact; do not edit the manifest to force migration.
- **Store refuses startup:** restore the original partition configuration. Never remove its persistent partition binding to bypass admission.

Stop only the two port-forwards you started. After retaining any needed test evidence, remove the disposable resources and temporary prototype credential files:

```sh
kubectl --context "$P1_CONTEXT" delete namespace "$P1_NAMESPACE"
rm "$P1_PRIVATE/alpha.key" "$P1_PRIVATE/beta.key"
rmdir "$P1_PRIVATE"
rm /tmp/hsm-p1-demo.json
```

Namespace deletion destroys these prototype PVCs. Check the explicit `hsm-p1-*` name first; the working lab is not a cleanup target. Continue with the [evolution plan](hsm-evolution.html) for undelivered milestones.


## Witnessed enrollment and whole-partition recovery

Use [P1 witnessed recovery](p1-witness-recovery.html) for version-2 realm-bound plans and format-2 snapshots, exact original ID/UID/application checks, complete journal verification, stale-source fencing and explicit fresh membership/owner-bound admission after restore. The separate [P2 witnessed recovery](p2-witness-recovery.html) binds the sign-only mode with a version-3 plan and revokes archived key grants. These are cold recoveries into new storage, not migrations or multi-partition atomic recovery. Local format-1 recovery remains available.
