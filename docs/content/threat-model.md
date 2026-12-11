Blurb: Source-backed boundaries, trusted actors, and concrete scenarios to test without confusing a learning simulator with hardware.

## Overview

HSM Lab is a vendor-neutral software learning platform. User context selects local Kubernetes; physical tamper protection and isolation from host/Docker/Kubernetes administrators are explicitly excluded. Applications use p11-kit forwarding; a C policy module obtains Go policy/audit leases before delegating cryptography to SoftHSM/OpenSSL. Management uses a separate authenticated HTTP API and short-lived worker processes.

A fresh-context, read-only architecture reviewer examined the actual paths and authority transfers. The parent checked the material source anchors and reconciled documentation distinctions. This model is architecture analysis, not a completed vulnerability scan.

| Component | Responsibility | Inspected source |
|---|---|---|
| Gateway table | Preserve the enforced native entrypoints | `gateway/wrappers.inc:37`, `gateway/wrappers.inc:730`, `gateway/wrappers.inc:766` |
| Policy and audit | Authorize calls and persist intent/completion | `internal/control/policy.go:64`, `internal/control/policy.go:143`, `internal/control/policy.go:224` |
| Management authority | Credential/session lookup, role checks, browser origin | `internal/control/http.go:55`, `internal/control/http.go:70`, `internal/control/http.go:198` |
| Worker authority | Server-controlled management environment and transient stdin | `internal/control/gateway.go:85`, `internal/control/gateway.go:94` |
| Recovery | Authenticated staging, token identity validation, store activation | `internal/control/backup.go:109`, `internal/control/http.go:531`, `internal/control/http.go:543`, `internal/control/http.go:575` |

### Effective resources

| Deployment or workflow | Resource or capability | Configuration and precedence | Safe effective value | Readers or recipients | Enforcing control | Evidence or unknowns |
|---|---|---|---|---|---|---|
| Kubernetes HSM | Engine objects | HSM_DATA default → generated SOFTHSM2_CONF | `/data/live/tokens`; config `/data/softhsm2.conf` | HSM-side engine/workers and trusted platform administrators | Private directory, engine umask, HSM-only PVC mount | `cmd/hsm-server/main.go:39`; `deploy/kubernetes.yaml:67` |
| Kubernetes HSM | Management state | HSM_DATA → Store.Open | `/data/management.sqlite` and WAL | Go service and trusted storage administrators | Private data mount; SQLite FULL/WAL; client lacks mount | `internal/control/store.go:60`; `deploy/kubernetes.yaml:67` |
| Bootstrap | Administrator credential | Empty identity table → private file and stored hash | `/data/bootstrap-admin.key`; value intentionally omitted | Authorized bootstrap operator | Random 256-bit secret; mode 0600; hashed authentication | `internal/control/store.go:117` |
| Gateway → policy | Policy/audit authority | HSM_POLICY_SOCKET fallback | `/run/private/policy.sock` | HSM-side same-UID processes | Socket 0600; Linux PID/UID peer check; absent from client mount | `internal/control/peer_linux.go:21`; `internal/control/policy.go:37` |
| Client → gateway | PKCS#11 forwarding | P11_KIT_SERVER_ADDRESS; HSM_GATEWAY_SOCKET | `/run/gateway/pkcs11.sock`; `/opt/p11-kit-client.so` | Client applications | Shared socket mount; fixed remote provider; gateway-owned table | `internal/control/gateway.go:36`; `gateway/wrappers.inc:37` |
| Gateway → engine | Cryptographic execution | HSM_ENGINE; HSM_MODULE server defaults | Private engine and policy libraries under `/opt` | HSM container processes | Client image/mount lacks engine, gateway library, and token files | `gateway/gateway.c:59`; `Dockerfile:36`; `deploy/kubernetes.yaml:67` |
| Browser/CLI | HTTP management | HSM_LISTEN fallback; local port-forward script | Pod `:8080`; host `127.0.0.1:8084` | Authorized local callers; pod peers only if reachable | API roles, cookie origin, HttpOnly/SameSite, CSP; loopback forwarding | `cmd/hsm-server/main.go:74`; `scripts/serve-local.sh:5`; CNI enforcement remains unverified |
| Restore validation | Plaintext staged store | Parent of live store → protected temporary staging config | `/data/restore-*/tokens` | Recovery handler and validation worker | Full age authentication, bounded regular-file layout, explicit config override | `internal/control/backup.go:109`; `internal/control/http.go:543` |
| Restore activation | Replace engine state and policy | Security role + RESTORE; staged rename | Live tokens and temporary `tokens.previous` | Authorized recovery officer | Maintenance drain, process-group stop, identity validation, startup refusal after interruption | `internal/control/http.go:575`; `cmd/hsm-server/main.go:41` |
| Explicit qualification | Privileged test credential handoff | Server file → pipe → client test stdin | Transient test authority; report in `outputs` | Authorized test harness | No credential printed; distinct from ordinary client privileges | `scripts/qualify-k8s.sh:6` |

## Trust boundaries and assumptions

### Assets and objectives

Protect private/secret objects, token PIN state, management credentials, policy integrity, persistent retry counters, and the correctness of audit and recovery outcomes. Ordinary application calls must retain the governed function-table path. Policy/audit outages must block new operations; interrupted outcomes must remain uncertain rather than falsely successful.

Management credentials authorize a role, while token PINs authorize engine operations. Token/key workflows require both relevant authorities. Backup and policy replacement use security management authority; restore adds possession of the selected recovery identity. A private-key inventory requires an operating role and user PIN, while an auditor can inspect public token, policy, identity, status, and audit metadata.

### Actors and starting capabilities

An ordinary client can submit PKCS#11 inputs, enumerate public metadata, and authenticate with a token user PIN it possesses. It lacks the management credential, SO administration path, private policy socket, engine library, and token volume. A hostile browser origin lacks a readable HttpOnly cookie and must pass exact-origin checks for cookie mutations.

Operators and auditors begin with their stated management roles. Security officers already have store recovery and policy authority; choosing an archive is an authorized privileged workflow, not a privilege gained merely by writing archive bytes. Processes already executing with the HSM container's UID/filesystem access and platform administrators are broader trusted actors.

### Enforced controls and explicit limits

The policy broker binds PID to Linux SO_PEERCRED and UID. It does not attest an executable or independently prove the HSM_CALLER string. The ordinary-client container/process/mount separation is therefore essential. Same-UID arbitrary code already in the HSM container is outside that application boundary.

The wrapper owns all legacy entries; newer interface retrieval cannot expose the backend table. Template, mechanism, and SO controls remain distinct. Imports include plaintext object creation and wrapped key admission under the explicit lab policy. Temporary handles never become stored durable identities.

Cookies are suitable for the selected local HTTP forwarding workflow: HttpOnly and SameSite=Strict, with an exact HTTP Origin requirement. They do not claim remote HTTPS deployment support. CLI file custody and destination selection remain caller obligations; its redirects are rejected.

The host, Docker, Kubernetes administrators, PVC provider, and private recovery-key holder remain trusted. NetworkPolicy enforcement depends on the installed CNI. Audit storage is locally durable rather than externally immutable. Restored engine PIN state can revert to the backup, while current management lockout counters and audit history remain current.

## Attack surface, mitigations, and attacker stories

The following are review hypotheses and qualification targets, not validated vulnerability findings.

| Priority | Scenario and capability gain | Prerequisites | Impact | Existing controls | Mitigation or qualification | Evidence |
|---|---|---|---|---|---|---|
| High | Ordinary client reaches an unwrapped backend path | Missing or incorrect gateway/table/mount boundary | Uncontrolled key operations or SO authority | Owned function table, unsupported interfaces, private mounts, application SO denial | ABI and mount-isolation tests; reject fallback paths | `gateway/wrappers.inc:37`; `gateway/wrappers.inc:730`; `internal/control/policy.go:64` |
| High | Policy/audit failure still releases a cryptographic result | Dependency or completion failure during a call | Unaccounted key use or falsely acknowledged mutation | Durable intent, completion acknowledgement, device error on failure | Outage and interrupted-operation checks; inspect state before retry | `gateway/gateway.c:97`; `gateway/gateway.c:142`; `internal/control/policy.go:143` |
| High | Operator or browser gains security administration | Management credential/role/origin boundary failure | Unauthorized recovery, policy replacement, credential issuance | Server-side role gates; cookie Origin and session controls | Role/CSRF tests, credential privacy, loopback-only forwarding | `internal/control/http.go:55`; `internal/control/http.go:70`; `internal/control/http.go:198` |
| High | Restore writes outside staging or replaces live state before validation | Authorized recovery request with crafted input | Corrupt token state or unintended filesystem write | Full age authentication, canonical regular-only layout, bounds, manifest/version checks | Traversal/link/duplicate/corruption tests; staging identity validation | `internal/control/backup.go:109`; `internal/control/http.go:543` |
| Medium | Opening another process or restarting bypasses PIN retries | Wrong PIN attempts and reconnect access | Increased guessing opportunity | Persistent token/user counters and serialized decisions | Multi-process/restart/recovery qualification | `internal/control/policy.go:93`; `internal/control/store.go:60` |
| Medium | Initialize an operation, then finish after mechanism revocation | Existing session and a policy update | Use under stale authorization | Per-operation mechanism memory and current-call policy | Pending-signature revocation test | `gateway/gateway.c:29`; `internal/control/policy.go:64` |
| Medium | Backup rollback overwrites current management authority | Privileged recovery with old archive | Old users or retry state reintroduced | Archive excludes current authority/audit/lockout database | Verify preserved management state and recovered crypto separately | `internal/control/backup.go:29`; `internal/control/http.go:584` |
| Medium | Resource pressure exhausts the shared lab | Reachable caller repeatedly submitting large/long requests | Availability loss | HTTP deadlines, archive/template/inventory bounds, session exercises, pod limits | Bound client concurrency; monitor resource use; do not infer production DoS assurance | `internal/control/http.go:38`; `deploy/kubernetes.yaml:52` |
| Low | Sensitive data enters command history, page storage, or output | Operator chooses unsafe secret handling | Local credential disclosure | PIN bodies use stdin/files; browser clears password inputs; raw templates absent from audit | Guide commands and evidence review; private file custody | `cmd/hsmctl/main.go:70`; `web/src/main.tsx:20` |

Archive encryption authenticates ciphertext, not the author's identity: anyone knowing a public age recipient can encrypt an archive. The authorized recovery officer must select an archive from a trusted source. Physical tampering and an already privileged host administrator do not represent newly gained capabilities inside this model.

## Severity calibration

**Critical:** a reachable ordinary application or unauthenticated caller obtains broad private-key material or control across the lab without already possessing management/platform authority. Such a claim needs an actual reachable control failure, not the observation that a host administrator can inspect software.

**High:** an operator escalates to recovery/policy administration, or a policy/audit outage permits sensitive operations through the governed path. Account for possession of existing credentials, token PINs, socket access, and deployment reachability.

**Medium:** a realistic bypass expands guessing, permits stale authorization, corrupts recoverable state, or meaningfully denies service under the stated ordinary-client boundary. Authorized selection of a recovery policy by a security officer is not itself escalation.

**Low:** bounded metadata disclosure, self-only misuse, or limited hardening gaps without demonstrated added authority. Hardware properties, unqualified remote exposure, and CNI assumptions remain explicit unknowns rather than findings.

Local acceptance tests provide behavioral evidence for selected controls. They do not replace a repository-wide security audit or physical-product qualification.

## PQC interface extension

The 3.2 KEM table is owned by the gateway. New encapsulation and decapsulation calls acquire policy/audit leases and enforce private, sensitive, non-extractable result templates. Unexpected mechanism parameters survive transport and are rejected. Length queries and short buffers create no secret object. Private ML key values and seeds must remain unreadable under restrictive policy. External examples export public keys only. ML-KEM supplies no peer authentication: implicit rejection and HMAC confirmation tests must not be confused with a complete authenticated key-establishment protocol. New engine revisions and transport patches require classical regression and old-archive recovery checks as well as PQC tests.

## Probe metadata boundary

Read roles can inspect live mechanisms, visible public key metadata and retained operation summaries. Private/secret metadata requires an operating role and explicit token authentication; bad PINs still contribute to lockout. Probe workers never request private key values or seeds. Only public RSA/EC parameters and nonsensitive length/attribute metadata are read. Downloads contain inventory/evidence metadata and preserve scope labels. Successful output-length queries are excluded from execution counts; historical ambiguity and interrupted outcomes remain visible. The probe does not establish protocol assurance or describe cryptography outside the PKCS#11 gateway.

## Credential lifecycle boundary

Staged issuance stores only a pending hash. A pending credential grants no normal API authority; matching possession and an unexpired, current-generation issue are required for activation. CLI activation follows exclusive mode-0600 saving, flush/read-back checks and directory synchronization. Rotation, revocation and expiry deny subsequent bearer/cookie requests; already admitted operations may complete. Existing credentials migrate without implicit expiry, and remain labeled legacy until changed.

Administrator recovery preserves the target role. Bootstrap retirement requires an active individual administrator; it is explicit and audited. All-administrator recovery requires trusted filesystem/cluster access and a stopped service, enforced against concurrent daemon/recovery use by an advisory lock. This is a deliberate trusted-operator recovery path, not an isolation guarantee against host administrators. Local credential files are plaintext and rely on private permissions and host disk encryption. See [credential qualification](credential-verification.html).

## Planned threat-boundary changes

The [HSM evolution plan](hsm-evolution.html) proposes a stronger boundary; it does not establish that boundary today. Candidate designs must bind trusted application admission to every native call, enforce partition membership in management and native paths, resolve key policy identity inside the trusted boundary, and reject stale/replayed authority. Role names, mutable labels/IDs and a caller-supplied environment category are not substitutes for that binding.

External deployment adds untrusted networks, certificate/identity lifecycle, proxy/origin/CSRF behavior, overload/replay handling and attributable requests to the qualification scope. Quorum adds exact-operation and approver independence invariants. A witness in the same mutable trust domain cannot supply independent audit evidence. Replication adds stale authority, split-brain and consistent lockout/audit obligations. These are design and test requirements, not newly validated vulnerability findings or remediations. Host/platform administrators remain trusted, and no remote listener, ACL, approval or replica is activated by these documents.

## Experimental partition boundary

The [P1 prototype](partitions.html) places unrelated partitions in separate HSM containers with private PVCs/configuration/authority databases. A preprovisioned application socket mount is a bearer capability; processes sharing that mount share its application authority. Trusted registered workers within a partition share its UID and are not mutually hostile isolation domains. The engine has no cluster credentials or elevated capabilities.

Native calls require controller-owned admission, live registered process group, matching partition and current finite grant generation. Unknown/forged, expired or revoked registrations fail closed, and grants do not survive restart. Every supported operation retains the policy/audit gateway. Authority loss after delegation can have effects: record actual outcomes or unresolved intents, withhold successful acknowledgement and require operator inspection before retry. Partition-labelled archives prevent accidental foreign activation, but archive producer provenance against a recovery-key holder remains a separate future control.

This does not qualify central membership, per-key ownership, remote authenticated native transport, CNI network isolation, hostile HSM containers, hardware assurances or safe production migration. The working lab is not automatically converted to this mode.


## P3 witness trust boundary

The [witnessed-audit design and procedure](witnessed-audit.html) assume an honestly operated witness retaining its signing identity and full checkpoint state outside the HSM database owner's mutable storage. A local rehearsal shares laptop and cluster administrator trust, so its ownership separation is simulated. Hashes and signatures detect changes against retained checkpoints, while metadata truthfulness and live host memory remain within the trusted HSM-host boundary. A compromised witness signing key or rollback of every independent checkpoint defeats that witness's historical assurance. Fresh nonce-bound queries prevent replaying captured older responses as a new observation.

## Witnessed adoption and recovery boundary

[Existing-store enrollment](audit-adoption.html) preserves original events and labels them historical baselines. Publishing their hashes now does not prove they were witnessed before execution. Recovery requires authenticated archive contents plus a source-witnessed ciphertext-publication record, original witness identity and a complete independently retained journal through its fresh head. Missing bodies, stale history or re-encrypted substitutes are rejected. A pending target cannot start normally or silently select local audit. Extending the retained stream fences the older writer, while already admitted operations retain outcome uncertainty.

Key/PIN/policy state comes from the archive point. Later audit metadata cannot reconstruct those values. All archived management access is revoked before selected replacement access is saved. Host recovery operators remain trusted. The current bounded recovery contract excludes combined P1/P2 adoption/recovery, independent remote custody and a gap override. The companion [collector](audit-retention.html) adds asynchronous event-body copying with its own qualification and loss window.


## Retention collector boundary

The collector treats source pages as untrusted and validates complete batches against independently pinned witness evidence. Source/witness credential or transport failure, divergent history and storage errors preserve the previous committed prefix and deny healthy readiness. Credentials are reloaded from private files, redirects and remote plaintext are rejected, and monitoring omits journal selectors and identities. Standalone exports require a consistent retained snapshot matching a fresh witness head, including after the source is lost.

Asynchronous copying leaves a loss window. A recent health observation cannot guarantee that later event bodies were retained. Missing/unreachable monitoring, stale evidence, lag and storage pressure require independent operator alerts; configured rules are not proof of notification delivery. Private file permissions do not make the collector immutable to its host owner. Source, collector and witness on one laptop share that administrator and disaster boundary. Synchronous custody, independent remote operation and segmented archival remain separate gates.


## Scanner identity and transport boundary

The [scanner profile](secure-scanner.html) requires a trusted TLS 1.3 client certificate and a separate opaque credential bound to the leaf DER fingerprint. Certificate names and forwarded headers do not identify an application. Credentials are hashed, pending access is inactive, and generation/expiry/revocation are checked per request and before result release. Machine credentials grant no management session or native PIN authority. Read scopes expose only their declared unpartitioned metadata; cross-partition policy remains unqualified.

The router denies all other routes, mutations, body/query input and browser cookie/origin input. Private inventory is not enabled by possession of a PIN. Connection/request/concurrency and output budgets constrain the declared profile; this is not Internet denial-of-service or hostile-host isolation qualification. Transport and TLS rejections are bounded pre-admission counters; authenticated HTTP requests retain attributed intent/completion without raw inputs. Witness or completion failure withholds results. An already admitted metadata read may execute even when its result is later denied.

The service owner controls certificate/CA provisioning and coordinated server trust rotation. Dedicated leaf binding and identity revocation do not implement federation, automatic CA/CRL lifecycle or external secret-vault custody. Full cold restore must not revive archived service access. Local cluster/host administration remains trusted and deployment ownership/network controls need intended-environment acceptance.


## Supervision profile and preflight trust

Lifecycle profiles are owner-only, context-bound local inputs, not remote commands. Original PVC UIDs, independently selected witness identity and immutable profile digest prevent accidental storage replacement or silent retargeting. Only live parent-owned child objects authorize restart/termination. Stale PID metadata or an occupied unmanaged port does not authorize process adoption or killing. Image-cache uncertainty blocks source maintenance.

Preflight does not read token PINs, decrypt recovery identities, enroll a store or claim remote custody/physical assurance. Metadata reads can advance source audit. A source-prefix check and fresh witness signature establish the declared observation, while human custody flags remain attestations. The owned collector must be live and currently healthy for operations readiness; its saved health file is not liveness. Native admission remains the existing witness/policy boundary, and asynchronous retention can still lose an uncollected tail.
## Stateful one-time signing state

For the opt-in [LMS/XMSS profile](stateful-signatures.html), a native application may control messages, handles, mechanism parameters and templates, but cannot choose a signing index. The gateway binds private index-service capabilities to the authorized process, token, function and mechanism. Each reservation is durably witnessed before the backend uses it; unresolved reservations remain spent. Querying output sizes, short buffers and rejected templates must consume no leaves.

An old encrypted source archive must not roll back signing state. Strict recovery imports the complete verified current reservation/retirement journal, invalidates archived access and fences the older source. A recovered witness is persistently read-only, including when its command omits the observer-only flag. Loss of the current independent authority requires replacement keys rather than resuming old signing material.

These controls assume honest independently retained witness history. They do not withstand a trusted administrator deliberately removing recovery fences or coordinated rollback of every independent record. Shared-host Kubernetes separation is a rehearsal boundary; hardware monotonic counters, SP 800-208 module assurances and FIPS validation are not claimed.
