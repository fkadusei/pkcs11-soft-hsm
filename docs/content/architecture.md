Blurb: Trace an application call across the gateway, policy service, cryptographic engine, and private Kubernetes volumes.

## Components and their jobs

| Component | Job | Source |
|---|---|---|
| Client module | Preserve the native PKCS#11 application interface and forward calls | Pinned p11-kit revision b4e0b5ac with wrapping and strict PQC parameter serializers |
| C gateway | Wrap the legacy function table, enforce templates and active mechanisms, obtain policy/audit decisions | `gateway/gateway.c`, generated `gateway/wrappers.inc` |
| Go control service | Authorize management workflows; persist policy, retries, identities, and audit | `internal/control`, `cmd/hsm-server` |
| Management worker | Perform one token/key request in its own module context with transient credentials | `internal/p11/worker.go` |
| SoftHSM/OpenSSL | Own object storage and perform cryptographic primitives | Checksum-pinned upstream PQC revision 9ad87341 with OpenSSL 3.5 |
| Console and CLI | Present the same versioned management operations | `web/src`, `cmd/hsmctl` |

<img class="diagram" src="assets/architecture.svg" alt="Kubernetes client and HSM containers connected through a private PKCS11 gateway socket">

## Application operation flow

The client loads `/opt/p11-kit-client.so` and connects to the shared socket. p11-kit gives independent application connections their server-side module contexts. The C module obtains a policy lease over a different socket, reachable only inside the HSM container.

The service validates its local peer credentials, stores audit intent, and applies current policy. The gateway delegates the accepted function to the private engine. It sends only result metadata for completion and releases the result to the application only after acknowledgement. Failed or lost acknowledgements return a device error and preserve uncertainty in the audit state.

`C_GetFunctionList` returns the gateway table. `C_GetInterface` returns gateway-owned tables, including the 3.2 KEM subset. Every supported KEM call obtains the same policy/audit lease and protects result templates. These interfaces cannot expose the engine's original table. Unsupported operations remain unsupported rather than falling back to ungoverned execution.

## Management operation flow

HTTP authorization identifies the management principal and role. Cookie-authenticated mutations also require a matching browser Origin. An authorized token/key request starts a separate management worker process and supplies its PIN-bearing input through stdin.

The worker loads the same gateway module, so engine use is still audited. Management-only SO administration is distinguished by the server-controlled worker environment; an ordinary remote client cannot set that environment in the HSM process.

## Storage and mounts

The HSM container mounts the private data claim at `/data`, its private policy socket at `/run/private`, and the shared forwarding socket at `/run/gateway`. The client mounts only the gateway directory and its own temporary directory. Containers run as non-root, disable privilege escalation, drop capabilities, and do not receive a Kubernetes service-account token.

Engine objects live under `/data/live/tokens`. SQLite management state is `/data/management.sqlite`; transient session/object handles are not persisted. The bootstrap credential file is separate from its stored hash and remains private in the HSM volume.

## Lifecycle coordination

A maintenance barrier prevents new engine operations, drains active leases, and stops the gateway process group. Backup copies the quiesced store. Restore stages authenticated contents and validates token identities before activation. The application must rediscover its token and objects after restart.

## Extension boundaries

Kubernetes is a deployment platform here, not an HSM cluster. Quorum, replicated storage, and network transport require further qualification; the current file store and Unix socket do not establish them implicitly.

## Probe observations and execution evidence

The shared probe API performs discovery and object-metadata reads through isolated policy-gateway workers. Optional private/secret inventory requires an operating role and a transient user PIN. A named catalog describes identifiers without establishing their availability. Usage aggregates all retained audit history using final/single-part operation functions. New completion metadata distinguishes successful execution from output-length queries; an additive SQLite migration preserves older ambiguity rather than fabricating it. See [Algorithm probe](probe.html).

## Planned architecture is separate

The diagram above describes the implementation. The [planned authority flow](hsm-evolution.html#planned-authority-flow) is a separate, explicitly undelivered view: authenticated application admission, partition/key scopes, approval policy and independent audit witnessing. The preferred partition/worker direction needs a transport and privilege-boundary prototype. Do not read it as evidence that native callers already carry individual management identities.


## Opt-in P2 key authority

In a fresh private P1 partition, `HSM_KEY_POLICY=sign-only-v1` adds a logical-key registry and grants in the same authority database. The trusted management worker provisions immutable sensitive/non-extractable signing pairs and binds their engine-assigned file references to server-generated logical IDs. The C gateway resolves each object handle through the read-only `file-object-ref-v1` backend extension before policy authorization. No durable PKCS#11 handles, client selectors or labels confer authority. Per-call grant checks and captured initialization epochs enforce revocation/expiry; lifecycle calls default deny. Full cold recovery preserves registry and objects together while revoking historical authority. See [P2 scope, deployment and evidence](key-permissions.html).


## Native EC provider bridge

`provider-ec-v1` replaces the pinned engine's legacy EC key generation, ECDSA and ECDH operation calls with EVP provider APIs. `EC_KEY` remains the token representation and serialization bridge. OpenSSL configuration supplies provider properties. Provider failures propagate through the gateway as operation failures. The [native EC evidence](fips-ec-provider.html) covers both ordinary-provider behavior and a separate candidate-provider experiment. Other services and the complete module boundary require further qualification.


## Opt-in witnessed audit profile

The opt-in [P3 audit profile](witnessed-audit.html) adds immutable journal records and a separately administered checkpoint service. The normal lab keeps local audit mode. The witness retains hashes and sequences with signed, fresh-query checkpoints. Its signing key and database stay outside HSM mounts. The local rehearsal shares host/cluster administrator authority and models separate ownership. Fresh-store runtime qualification and unpartitioned existing-store enrollment/full recovery have passed bounded local rehearsals. Enrollment imports old audit rows as explicitly historical baselines. Format-2 recovery requires independently retained complete event bodies, the original witness and a witnessed ciphertext-publication hash. It publishes a pending target before extending the stream, fences the older writer and permits startup only after witnessed completion and durable access/receipt saving. See [enrollment and recovery](audit-adoption.html) and the separately qualified [P2 witnessed profile](p2-witness-recovery.html). Independent remote acceptance and production promotion retain separate gates.


## Independent event-body custody

The [continuous collector](audit-retention.html) runs outside HSM storage and pulls `/api/v1/audit/records` with current observer authority. It uses a separately pinned witness checkpoint as the fixed batch boundary, validates contiguous records, and commits their bodies and checkpoint atomically in private SQLite storage. It measures subsequent witness lag without blocking source writers. The collector has no engine, token volume or witness signing/writer material. Its loopback status/metrics service reports metadata and age-bounded readiness. Copying is asynchronous; loss of an uncollected witnessed tail remains a strict recovery failure. Local ownership separation is simulated.


## Opt-in scanner transport

A separate TLS 1.3 HTTP/1.1 listener handles [dedicated scanner reads](secure-scanner.html). Current client certificate fingerprint and a finite scoped machine credential identify a service independently of management users and token PINs. Its isolated router accepts public probe, reduced status and integrity reads. It buffers bounded responses until witnessed audit completion and rechecks authority before release. Accepted connections, handshakes, requests, native metadata output, usage groups and response sizes have explicit budgets. The public probe uses the same policy-gateway worker with a fixed read-only action.

Machine authority is a versioned hashed record in existing settings storage, with staged activation, immutable IDs, generations, expiry, scope and revocation. This adds no database schema migration. Platform restore removes archived machine authority; TLS private keys and issuer custody remain external deployment inputs. The local management console and Unix socket keep their existing interfaces. Partition-scoped access, full HTTPS management/console and broader external cryptography retain separate gates.


## Local lifecycle control plane

The [optional lifecycle supervisor](supervision-preflight.html) binds a private profile to its context, original source/witness PVCs, witness public pin and collector references. It reads image-cache metadata before source scaling, resumes only existing resources, verifies a fresh pinned witness head, and owns its loopback tunnels/collector child processes. Edited profiles stop rather than silently retarget. A live owned process and current health are required; cached readiness alone is insufficient.

The standalone preflight starts no process/service and performs no enrollment or authority/PIN change. Its authenticated metadata reads retain normal audit; recovery material is checked by ciphertext digest and permissions without opening the age identity. Supervision readiness does not change the asynchronous retention or native witness-admission contracts.
## Stateful signature authority

The opt-in [LMS/XMSS profile](stateful-signatures.html) adds a pinned Botan primitive adapter inside the private backend. A gateway-authorized call carries a temporary capability to a private Unix-socket index service. Clients receive neither that socket nor the engine/token-store mounts. Before signing, the service reserves a leaf in the independently witnessed audit journal; the backend signs at exactly that reserved index. A process-wide lock orders reservation and library use across concurrent calls.

Immutable encrypted key material and the complete witnessed reservation/retirement history form one logical key. Recovery requires the surviving current original witness and a journal through its freshly verified head. Recovered witness snapshots are persistently read-only; restoring an old source and authority together does not establish index freshness. This profile does not compose with P1/P2 or replicated failover.
