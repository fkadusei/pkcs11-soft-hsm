Blurb: Grant explicit partition membership, assign fixed application custody, and verify expiry/revocation through the console, API and native gateway.

<span class="status implemented">IMPLEMENTED · EXPERIMENTAL P1</span>

## What this slice provides

The opt-in [P1 deployment](partitions.html) now has partition-local user membership, application ownership, finite admission grants and a **Partitions & access** console view. Management data routes require an active membership in addition to the existing management role. Native applications are bound to an individual operating owner, current membership/assignment versions and credential generation. The gateway checks that authority before each call, after injected delay and on completion.

The working default deployment stays on its existing local access model. Its console explains that partition mode is disabled; this feature does not migrate its keys or create memberships there. Each partition still has a private management database and console URL. Central identity federation, a global partition directory, general per-key permissions, authenticated remote native transport and production migration remain planned. The separate [P2 sign-only prototype](key-permissions.html) now provides bounded RSA/ML-DSA grants on fresh stores.

## Authority and custody

| Authority | Meaning |
| --- | --- |
| Management credential | Authenticates an identity and role; does not alone grant partition data access or native login |
| Partition membership | Finite permission to enter the partition's data routes, within the identity's existing role |
| Application assignment | A preprovisioned endpoint belongs to one individual operating identity; auditors and bootstrap cannot own admission |
| Admission grant | A running server-registered worker, bounded by requested lifetime and membership, assignment and credential expiry |
| Token user/SO PIN | Separate PKCS#11 authentication; membership/admission does not replace it |

Administrators can manage identities, memberships and application admission without a data membership, so initial provisioning and recovery cannot lock out the control plane. **Administrators also need membership for token data, policy, audit, probes and normal operations.** Removing an administrator's membership blocks those data routes and owned native grants; revoke its administrator credential separately to remove control-plane authority. Removed members can still inspect/rotate their own credential and sign out.

An application socket is a deployment-issued bearer capability. Every process sharing its mount can act as its assigned application/owner. The console role of a human holding another application's mount is not authenticated over native RPC. Do not share mounts with other identities. Host, Docker and Kubernetes administrators remain trusted; the documented `kubectl exec` examples are for trusted operators, not permissions to give untrusted participants access to HSM pods.

**Endpoint custody cannot transfer to another identity through the API.** Updating a database owner would not withdraw an old socket mount. Reassignment therefore requires a newly provisioned endpoint name/volume and withdrawal of old access by the trusted deployment operator. A persistent identity incarnation and custody tombstone also prevent deletion/recreation of the same username from inheriting an old endpoint. Credential rotation within the same identity is supported, with fresh admission required.

## Operator sequence

Use empty disposable P1 storage first. Follow [deployment and private credential saving](partitions.html), then open that partition's console and select **Partitions & access**. The administrator sees:

1. Current partition ID/UID and its own membership state.
2. Members, roles, expiry and version, with grant/renew/remove controls.
3. Assignments restricted to preprovisioned endpoint names and active individual operating members.
4. Admission owners, effective state and expiry, with admit/revoke controls.

An auditor with membership sees metadata without mutation forms. Operating members see only their own assignments/grants and can admit/revoke those endpoints. Changing a client-supplied partition label or owner field does not select another store or override the controller's assignment.

### Establish individual access

Use the existing credential lifecycle to save before activation. For an empty disposable alpha partition, with the variables/private bootstrap file from the P1 guide:

```sh
bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" credential onboard --name application-owner --role operator --ttl 24h --output "$P1_PRIVATE/application-owner.key"
bin/hsmctl --url http://127.0.0.1:18084 credential activate --output "$P1_PRIVATE/application-owner.key"
```

Expected: privately saved individual credential and activated operator identity. Follow full [onboarding](onboarding.html) for a lasting administrator; these demo bootstrap controls are not intended for continued participant use.

### Grant membership before data access

For the disposable bootstrap administrator's provisioning operations, explicitly grant its `admin` membership. Give the individual application owner a separate membership:

```sh
printf '%s\n' '{"ttl_seconds":3600}' | bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request PUT /api/v1/partition/members/admin -
printf '%s\n' '{"ttl_seconds":3600}' | bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request PUT /api/v1/partition/members/application-owner -
```

Expected: active memberships with expiry and a version. In an individually administered lab, substitute the actual administrator name. Before membership, authenticated data requests return HTTP 403; successful sign-in alone is insufficient. Membership lifetimes are 1–31536000 seconds. Every renewal invalidates the identity's prior application grants and requires readmission.

Provision tokens/PINs using the [operator guide](provisioning.html) before admission. Token initialization, reset, backup and gateway maintenance revoke grants as before.

### Assign a fixed endpoint and admit it

```sh
printf '%s\n' '{"owner":"application-owner","ttl_seconds":3600}' | bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request PUT /api/v1/partition/assignments/signer -
printf '%s\n' '{"name":"signer","ttl_seconds":900}' | bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/application-owner.key" request POST /api/v1/applications -
bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/application-owner.key" request GET /api/v1/applications
```

Expected: `signer` belongs to the individual owner, and the grant is active. The returned expiry is capped by all authority deadlines; admission never extends them. An owner can manage only its own assigned endpoints; an administrator can act on behalf of an assigned owner. Auditors cannot own or admit native workers. No admission capability, credential hash or PIN is returned to the client.

The assigned client still loads `/opt/p11-kit-client.so`, opens its token and authenticates with the token PIN. Use [Python/Go/Java integrations](integration.html) and the qualified [PQC examples](pqc.html). Application ownership does not establish ownership of individual keys. Operating members still need token authentication and remain subject to the shared partition policy; per-key sharing and permissions are not part of this slice.

### Revoke and verify

```sh
bin/hsmctl --url http://127.0.0.1:18084 --token-file "$P1_PRIVATE/alpha.key" request DELETE /api/v1/partition/members/application-owner
```

Expected: membership, that identity's assignments and its grants are revoked, affected native workers stop, and future data requests fail. An already initialized multipart native operation cannot finalize using the revoked grant. Other owners' endpoints remain usable. A renewed membership alone does not revive a removed assignment: explicitly review/reassign the same identity, then readmit.

Credential rotation/revocation/expiry invalidates old grants too. A newly activated credential can explicitly revoke/readmit an unchanged assignment; old grant capabilities do not follow the rotation. Deleting an identity invalidates its authority; a recreated username is a new incarnation and requires a new endpoint name.

## Developer error and audit contract

Membership and role checks apply to HTTP data routes and the management workers they invoke, including probes and staging inventory. Workers receive server-owned principal context; a client header or environment string cannot supply that authority. Native application calls derive their owner from the registered assignment, not a caller assertion.

Check HTTP 401 for invalid credentials, 403 for missing membership/ownership/role and 409 for invalid/expired authority, conflicts or prohibited custody changes. PKCS#11 callers can receive an authorization/device error when authority disappears. Discard sessions/handles, inspect the current grant and ask for explicit admission. Never fall back to a broad legacy socket or software key.

Revocation cannot promise cancellation of an operation already executing. A management request or native call may have effects before authority loss. The server withholds stale success acknowledgements, preserves actual engine/HTTP outcomes and records an authority-loss reason; interruptions can remain unresolved. Inspect audit and durable state before retrying a mutation. This is not exactly-once execution or forensic erasure of previously read metadata.

Native audit attributes partition, application, grant generation and assigned owner. Management HTTP audit identifies the principal; management gateway calls now carry that same server-owned principal. PINs, credential values, credential hashes and raw templates are not audit fields.

## API reference

| Route | Access |
| --- | --- |
| `GET /api/v1/partition` | Own access state; returns `enabled:false` for the default deployment |
| `GET /api/v1/partition/members` | Administrator roster |
| `PUT /api/v1/partition/members/{name}` | Administrator; `ttl_seconds` |
| `DELETE /api/v1/partition/members/{name}` | Administrator; revoke membership, assignments and grants |
| `GET /api/v1/partition/assignments` | Active member; owner-filtered, or administrator/auditor metadata |
| `PUT /api/v1/partition/assignments/{name}` | Administrator; `owner`, `ttl_seconds`; fixed custody enforced |
| `DELETE /api/v1/partition/assignments/{name}` | Administrator; revoke assignment and grant |
| `GET /api/v1/applications` | Own grants; administrator/auditor can inspect metadata across this partition |
| `POST /api/v1/applications` | Assigned operating owner or administrator; `name`, `ttl_seconds` (1–86400) |
| `DELETE /api/v1/applications/{name}` | Assigned operating owner or administrator |

There is no route that creates arbitrary socket mounts or selects an engine store from a client-supplied partition ID. The published OpenAPI inventories the implemented routes; the entire API remains management, not general REST signing/encryption.

## Backup, upgrade and recovery

Memberships, assignments, immutable identity/custody metadata and grant bindings are captured in [full-platform archives](platform-recovery.html). Cold recovery preserves identity/custody lineage but revokes all memberships, assignments and grants. The recovered administrator can inspect control-plane metadata, then explicitly grant reviewed membership/assignments before data access or native admission. Bootstrap does not regain access.

Starting this version on an existing P1 store adds the new authority tables and grants no implicit membership or ownership. Existing token objects, PINs, identities and audit remain. Prior workers are revoked on restart. The default working store is not converted.

P1 full archives from the pre-membership `ed17cb2` schema require that matching version for recovery; strict schema checks reject them with this version. Do not remove schema/custody records to force a restore. Legacy/default-mode archives from that version retain the unchanged legacy schema. Production migration, cross-version conversion and central directory recovery remain separate gates.

## Qualification and cleanup

```sh
make check
python3 tests/qualify_membership.py --context "$(cat .lab/kube-context)"
python3 tests/qualify_partitions.py --context "$(cat .lab/kube-context)" --crypto-regression
python3 tests/qualify_platform_recovery.py --context "$(cat .lab/kube-context)"
```

The dedicated membership suite passes seven groups: explicit data membership, role/owner/cross-partition denials, own endpoint admission, membership removal during a multipart operation, expiry bounds, credential rotation/readmission and attributed secret-free audit. Unit tests additionally cover late HTTP revocation, immutable custody after identity deletion/name reuse, stale binding versions, Linux policy-lease ordering and registry failure. Existing classical/PQC and whole-platform recovery suites use explicit synthetic memberships; these are test setup, not automatic product enrollment.

The suites create and delete their own disposable namespaces. Browser checks use a disposable administrator/auditor fixture and verify controls, labels, responsive layout and read-only presentation. Results are under `outputs/membership-qualification.json`; CI uploads its own receipt. Neither a green UI nor green CI qualifies central federation, untrusted Kubernetes administrators, arbitrary endpoint transfer, per-key ACLs, remote native identity or high-concurrency budgets. See [the roadmap](roadmap.html).

## Bounded operating qualification

The [P1 load/failure profile](p1-load-qualification.html) now measures concurrent clients and checks resource cleanup. Idle expired/invalidated workers are automatically retired; this never renews admission. It remains a provisional laboratory envelope, not production capacity qualification.
