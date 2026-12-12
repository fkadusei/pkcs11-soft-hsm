Blurb: Script administration through one versioned management API while applications keep their native PKCS#11 interface.

## Authentication and authority

The base path is `/api/v1`. CLI clients send `Authorization: Bearer` using their private credential file. The console exchanges an existing management credential for a maximum 30-minute HttpOnly, SameSite=Strict cookie. Cookie-authenticated mutations require an Origin exactly matching the local HTTP host.

Management credentials and token PINs have different purposes. PINs appear only in the authorized request that needs them; they are not logged as raw request bodies or stored in SQLite. The application cryptographic interface is PKCS#11, not these HTTP endpoints.

Download the [OpenAPI route inventory](assets/openapi.json). The generator checks it against the actual Go route registrations.

## Read operations

| GET path | Response |
|---|---|
| `/me` | Current principal name and management role |
| `/status` | Engine/profile, gateway state, tracked sessions, policy, and exercises |
| `/tokens` | Token serial, label, initialization state, and flags |
| `/policy` | Retry limit, import/extractability exceptions, mechanism allowlist |
| `/audit` | Latest 250 operation records, including intent/completion state |
| `/identities` | Names, roles and credential state/expiry/generation, never stored hashes |
| `/labs` | This principal's acknowledged lab IDs |

These require a recognized management identity, including an auditor. Token-object inventory additionally requires the user PIN and an operating role.

## Token and key workflows

| Method and path | Body and result |
|---|---|
| `POST /tokens` | `label`, `so_pin`, `pin`; returns initialized token metadata |
| `POST /tokens/{serial}/reset` | Replacement label/PINs and `confirm` equal to serial; destroys old objects |
| `POST /tokens/{serial}/pin` | `pin`, `new_pin`; normal user PIN change |
| `POST /tokens/{serial}/recover` | `so_pin`, `new_pin`; authorized user PIN recovery |
| `POST /tokens/{serial}/keys/inventory` | `pin`; returns safe attributes of token objects |
| `POST /tokens/{serial}/keys` | `pin`, `label`, `algorithm`, `bits`, optional `extractable`; returns stable ID |
| `POST /tokens/{serial}/keys/{id}/destroy` | `pin`, `confirm` equal to ID; returns destroyed-object count |

Generation accepts `RSA` with 2048/3072/4096 bits, `EC` with 256/384, `AES` with 128/256, and `HMAC` with 256/384. ML-KEM accepts `parameter_set` 512/768/1024 and ML-DSA accepts 44/65/87 as strings; defaults are 768 and 65. Omit `bits` for PQC. Inventory includes `parameter_set` for PQC objects. Extractability defaults false and still requires the appropriate lab policy when requested.

## Administration and recovery

| Method and path | Authority and body |
|---|---|
| `PUT /policy` | Security authority; complete policy JSON |
| `PUT /exercises` | Administrator; latency, availability, session cap, audit-outage flags |
| `POST /gateway/restart` | Administrator; empty JSON object; invalidates sessions |
| `POST /identities` | Administrator; `name`, `role`; returns 201 and a one-time credential |
| `DELETE /identities/{name}` | Administrator; cannot remove the current authorizing identity |
| `POST /backups` | Security authority; public age `recipient`; returns base64 encrypted archive |
| `POST /restores` | Security authority; base64 `archive`, private `identity`, `confirm:"RESTORE"` |
| `PUT /labs/{lab}` | Recognized principal; empty JSON object; acknowledges that lab |
| `DELETE /session` | Ends a console cookie session |

## CLI examples

```sh
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/operator.key tokens
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/auditor.key audit
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/officer.key \
  request PUT /api/v1/policy /private/path/policy.json
```

For transient secret-bearing bodies, use a private file or stdin (`-`). Never place PINs in command arguments. The CLI prints API responses; identity creation responses themselves contain credentials and must be handled accordingly.

## Errors and uncertain outcomes

401 means authentication is missing or invalid. 403 means authority or browser-origin policy denied the operation. 400/415 indicate request shape or content type problems. 409 indicates a conflict, including active calls during a policy update. 422 contains a bounded engine or recovery error. 503 indicates an unavailable dependency or incomplete acknowledgement.

After a mutation's uncertain failure, inspect audit and durable state before retrying. An HTTP error is not proof that a cryptographic side effect did not occur.

## Algorithm probe API

`GET /api/v1/probe` permits read roles, including auditors. `POST /api/v1/probe` requires an operating role and `{ "token": "SERIAL", "pin": "USER_PIN" }`; it authenticates that token for safe key metadata. Both return named live capabilities, scoped key-type counts and full-history algorithm-use aggregates. See [the probe guide](probe.html) and the OpenAPI schema. `hsmctl probe` emits the public report.

## Standalone API consumer

The independent `clients/hsm-probe` module consumes `/api/v1/probe` over authenticated HTTP(S), validates version-1 report scopes and evidence counts, and exports a client-versioned envelope. It performs no administration. See [the external-client guide](external-probe.html). Existing read roles support GET; authenticated POST still requires an operating role and token user PIN.

## Credential lifecycle

Management access now supports private saving, staged rotation, expiry and recovery. See [guided onboarding](onboarding.html), [credential lifecycle](credentials.html) and [management recovery](credential-recovery.html). Select an individual private file with `./scripts/labctl configure --credential-file FILE` for persistent lifecycle status, audit and probe access; `HSM_CREDENTIAL_FILE` provides an explicit override. The standalone external client accepts the same file through `--credential-file`. Token PINs and age backup identities remain separate.

| Credential endpoint | Contract |
| --- | --- |
| `GET /credentials`, `GET /onboarding` | Own credential metadata and setup status |
| `POST /credentials/issues` | Administrator; `name`, `role`, optional `ttl_seconds`; returns 201 with pending credential and ticket |
| `POST /credentials/rotate` | Any authenticated role; optional `ttl_seconds`; issues its own pending replacement |
| `POST /credentials/activate` | Pending bearer; `issue_id`; current-generation idempotent activation |
| `POST /identities/{name}/credentials/recover` | Administrator; optional `ttl_seconds`; pending replacement retains target role |
| `POST /identities/{name}/credentials/revoke` | Administrator; exact `confirm` name; self-revocation refused |
| `POST /onboarding/complete` | Active individual administrator; optional `retire_bootstrap` boolean |

## Planned external API contract

The [external-access plan](hsm-evolution.html#secure-external-access-gate) distinguishes hardened external management from authenticated native cryptography and an optional general HTTPS crypto API. The current OpenAPI inventories only implemented routes; no proposed signing/encryption endpoints or mTLS/scoped-key guarantees are added here. Existing bearer authentication alone does not qualify a public deployment. HTTPS browser origin/cookie/proxy handling, unique service identities, scopes, expiry/revocation, limits and audit require explicit implementation and negative tests. Local forwarding remains the supported default.

## Experimental application admission

These implemented routes are active only with opt-in [partition mode](partitions.html); the default lab returns 404 after authentication. Each partition uses its private authority database, with no request header selecting another store.

| Route | Permission and behavior |
| --- | --- |
| `GET /api/v1/applications` | Read role; partition and grant metadata, never an admission secret |
| `POST /api/v1/applications` | Administrator; `name` must match a preprovisioned mount; `ttl_seconds` is 1–86400; returns 201 |
| `DELETE /api/v1/applications/{name}` | Administrator; persist revocation and terminate the registered process group |

An active duplicate registration returns 409. Restart and maintenance revoke grants; readmission is explicit. Application mounts are bearer capabilities issued by the trusted deployment operator, not remote workload authentication. Native expiry/revocation checks and actual-outcome audit semantics are described in the prototype guide. These routes do not add per-key ACLs or public cryptographic endpoints.

## Offline whole-platform recovery

[Complete platform recovery](platform-recovery.html) uses trusted-host `hsm-server platform-backup` / `platform-restore` commands and the Kubernetes wrapper. It adds no HTTP authority-replacement route. Existing `/backups` and `/restores` remain token-store operations. Full recovery targets fresh storage, invalidates historical credentials/cookies/issues/grants and saves a new limited administrator credential. Kubernetes authority is separate from management roles.

## Partition membership and ownership

[Partition-local membership](partition-membership.html) gates data routes in opt-in P1 mode. Administrator identity/membership/admission controls and own credential recovery remain available without data membership; they do not grant implicit token access. The assigned operating owner can admit/revoke its endpoint. Fixed endpoint custody prevents unsafe transfers to another identity. Server-owned principal context also gates management workers. The default deployment remains unchanged. See OpenAPI for the seven new scope/membership/assignment operations.

## Runtime metadata

`GET /api/v1/runtime` is authenticated read access, additionally membership-scoped in P1. It exposes process/group/session counts, Linux container-cgroup-v2 resource counters and broker readiness; command lines, environment and secret material are excluded. Unsupported metric coverage stays explicit. See [the runtime contract](p1-load-qualification.html#runtime-telemetry).


## Experimental P2 key policy

See [the per-key signing guide](key-permissions.html) for the fresh-store boundary and runnable workflow. `GET /api/v1/key-policy` reports whether the profile is enabled. `GET/POST /api/v1/key-policy/keys` lists visible logical keys or provisions RSA-2048/ML-DSA-65 for an active operating owner (security role). `GET /api/v1/key-policy/keys/{id}/grants` returns visible grant metadata. Owners/administrators use `PUT/DELETE /api/v1/key-policy/keys/{id}/grants/{application}` to grant/revoke signing; PUT accepts `ttl_seconds` 1–86400. `DELETE /api/v1/key-policy/keys/{id}` retires use and preserves physical objects. No API supplies crypto privileges to an auditor. All routes require authenticated role/membership checks and mandatory audit; native operations independently enforce the same key registry. Token-only backup/restore is forbidden in P2.


## Offline audit adoption and witnessed recovery

These trusted-host commands require a stopped, exclusively locked store and private outputs. They add no management HTTP mutation route. See [the operator procedure](audit-adoption.html) for prerequisites, examples, verification and failure handling.

| Command | Required inputs and behavior |
| --- | --- |
| `hsm-server audit-inspect` | `--data-dir`, `--witness-config`, `--output`: save exact historical audit boundary/digest and fresh pinned stream for review |
| `hsm-server audit-enroll` | Same store/config, `--plan-file`, new `--output`, `--confirm ENROLL_WITNESSED_AUDIT`: import historical baseline without changing original outcomes |
| `hsm-server audit-export` | `--data-dir`, `--witness-config`, new `--output`: save complete private JSONL journal to separate custody |
| `hsm-server platform-backup` | Witnessed stores additionally require `--witness-config` and `--journal-output`; archive publication binds ciphertext hash in the retained stream |
| `hsm-server platform-restore` | Witnessed format 2 additionally requires `--witness-config` and `--audit-journal`; complete history, original stream, new target and saved replacement access are mandatory |
| `hsm-server platform-restore-resume` | `--target-dir`, `--witness-config`, `--credential-output`, `--confirm RESUME_WITNESSED_RECOVERY`: complete an explicitly pending target without discarding acknowledged evidence |

The independent `hsm-audit` verifier reports `legacy_baseline_records` and historical execution assurance. Baseline records were not witnessed at their original execution time. Combined P1/P2 adoption/recovery remains outside this bounded contract.


## Bounded journal retention API

`GET /api/v1/audit/records?after=N&through=M` requires a current administrator/auditor and active partition membership where enabled. Both explicit bounds are required, `0 <= N <= M`; repeated/unknown parameters are rejected. The response has version, profile, stream, after, through, next and at most 128 records. Its envelope is untrusted until the collector validates the complete prefix against an independently obtained witness checkpoint. It adds no engine or mutation authority and does not generate recursive audit events. [Collector commands and monitoring](audit-retention.html) describe private custody, asynchronous lag, recovery export and outage behavior.


## Dedicated scanner authority and listener

The [scanner API](secure-scanner.html) has a separate [OpenAPI contract](assets/scanner-openapi.json), mandatory mTLS plus certificate-bound machine keys, and only three bodyless GET routes. It uses dedicated identity metadata rather than human management roles. The optional listener requires `HSM_SCANNER_CONFIG`, an explicit witnessed profile and unpartitioned storage; the default deployment does not publish it.

Administrative management routes are `GET /api/v1/scanners`, `POST /api/v1/scanners/{name}/issues`, `POST /api/v1/scanners/{name}/activate`, and `DELETE /api/v1/scanners/{name}`. They require administrator permission, normal management audit and existing origin rules. Issuance returns a one-time pending secret; activation requires the saved proof. The CLI saves privately before activation. Scanner hashes and pending secrets are not returned by list/status. Full cold recovery invalidates archived machine authority.


## Witness-only offline recovery

`hsm-witness recover` validates an independently anchored age snapshot and signed checkpoint into a new private directory; it does not expose a REST restore endpoint or activate a service. `hsm-witness serve --observer-only` refuses all commits during isolated inspection. See [isolated witness recovery](witness-recovery.html) for exact flags, trust inputs, rejection behavior and disposable-cluster verification.


`hsm-witness recover-config` prepares original TLS/service files in a new private directory after independent certificate/source binding and witness-state checks. It creates no REST recovery endpoint and selects no activation profile. See [the command contract](tls-config-recovery.html#offline-command-contract).


Witnessed P1 `hsm-server platform-restore` and `platform-restore-resume` require `--partition` and `--partition-uid` to confirm the original authenticated realm. P1 `audit-inspect` produces a version-2 plan with immutable partition/application scope; unpartitioned plans remain version 1. See [the P1 command workflow](p1-witness-recovery.html). This adds no REST cryptographic endpoint.
## Stateful signing budgets

`GET /api/v1/stateful/budgets` gives authenticated readers a witnessed LMS/XMSS budget report without a token PIN. It returns `enabled: false` in local mode. When enabled, every read verifies the original witness; a failed check returns 503. Reported identities come from the registration/reservation journal, so verify actual token objects with PIN-protected inventory before cutover. `remaining_signatures` includes burned uncertain reservations. `PUT /api/v1/stateful/budgets/policy` is administrator-only and changes the warning/critical notice counts, not a key or signing index. See [lab 07](lab-stateful-rotation.html) for request bodies and failure checks.
