# HSM Lab

A PKCS#11 software HSM learning platform for developers and operators. Real cryptography runs in **pinned SoftHSM PQC revision / OpenSSL 3.5**, behind a native policy/audit gateway. A Go management API and CLI, React console, and offline documentation teach key custody and operations before hardware deployment.

**Primary deployment: local Kubernetes**, including the current kind cluster. Applications use a client sidecar; only the HSM container mounts the persistent token store. Host, Docker, and Kubernetes administrators remain trusted.

Already joining someone else’s deployment? Read [Join an existing lab](docs/content/join-existing-lab.md) before deploying or requesting credentials.

## Start the lab

Prerequisites: Docker, Kubernetes, `kubectl`, `make`, and `kind` for kind clusters. Confirm your selected cluster before first deployment.

```sh
kubectl config current-context
make images
make deploy
make start
```

Open [the console](http://localhost:8084/) and [the documentation](http://localhost:8084/docs/). Port forwarding listens only on `127.0.0.1`. The selected context is saved in `.lab/kube-context`; override it explicitly with `HSM_KUBE_CONTEXT` when choosing another supported local cluster.

After restarting the laptop, start Docker Desktop, then run **`make start`**. It resumes the existing lab and starts a detached website supervisor; you can close the terminal. The supervisor reconnects after a dropped port forward or pod replacement. It does not rebuild images, reset tokens, delete storage, or change your active kubectl context.

## Lifecycle and observability

| Command | Action |
|---|---|
| `make start` | Start/resume this deployment and its supervised local website |
| `make stop` | Stop the website and scale this deployment to zero; preserve PVC and all HSM state |
| `make status` | Check Docker, saved cluster, workload, storage, website, and application faults |
| `make diagnose` | Collect a bounded diagnostic bundle under `outputs/diagnosis-*` |
| `make logs` | Show timestamped HSM logs |
| `make events` | Show namespace events in time order |
| `make resources` | Show configured resources and actual CPU/memory usage when metrics are available |
| `make audit` | Read the latest management/PKCS#11 audit records without printing the credential |
| `make monitor` | Repeat status until Ctrl-C |

The individual scripts are `scripts/start-local.sh`, `stop-local.sh`, `status-local.sh`, `diagnose-local.sh`, `logs-local.sh`, `events-local.sh`, `resources-local.sh`, `audit-local.sh`, and `monitor-local.sh`. Use `scripts/labctl --help` for options:

```sh
./scripts/status-local.sh --json
./scripts/logs-local.sh --follow --tail 100
./scripts/logs-local.sh --previous
./scripts/stop-local.sh --website-only
./scripts/monitor-local.sh --interval 5 --count 12
```

Stopping preserves keys, token PIN state, identities, policy, and audit history. It leaves Docker and unrelated Kubernetes workloads running. Startup deliberately refuses to recreate a missing cluster or occupied unmanaged port. Status returns nonzero for unavailable/degraded states. See the [lifecycle runbook](docs/content/lifecycle.md) and [diagnosis guide](docs/content/observability.md).

The recovered working lab uses a [retained host store and encrypted backup freshness guard](docs/content/retained-recovery.md). `make deploy` refuses a saved target with a missing PVC. Its dedicated cluster has a static Retain PV backed by a private macOS directory; `make status` checks the exact store binding and current archive. Off-device copies remain a separate required custody step.

The console must be opened through that HTTP URL. `web/index.html` is the React source entry and shows a launcher when opened directly from local files. For offline reading, open `docs/site/index.html`; the console's API operations still require the running service.

Follow [guided onboarding](docs/content/onboarding.md) to save bootstrap access privately, establish individual administrators, and verify recovery. `hsmctl credential` provides staged onboarding, private saving, rotation, expiry, revocation and recovery. The console's **Access & onboarding** page shows status and guided commands. Newly initialized bootstrap access expires after 24 hours; upgrades preserve existing credentials until explicitly changed.

Token SO/user PINs remain separate. The [Developer Guide](docs/content/developer.md), [Operator Guide](docs/content/operator.md), [credential lifecycle](docs/content/credentials.md), and [management recovery](docs/content/credential-recovery.md) contain commands, expected results, troubleshooting, and cleanup.

## Validate

```sh
make qualify
python3 tests/policy-outage.py
```

Qualification uses disposable lab tokens, real native clients, independent cryptographic checks, fault/recovery exercises, and Python/Go/Java examples. Reports are written under `outputs/`. The outage check temporarily hides and restores only the private lab policy socket.

Local development checks require Go 1.27+, Node 24+, and Python 3.11+:

```sh
python3 -m venv .lab/docs-venv
.lab/docs-venv/bin/pip install -r requirements-docs.txt
cd web
npm ci
cd ..
make docs
make check
```

The image build performs compilation and documentation generation in containers; these host tools are optional for starting the lab. See [verification](docs/content/verification.md) for the recorded environment and limits.

## Included

- Enforced legacy PKCS#11 gateway with explicit unsupported entrypoints and no unwrapped fallback.
- RSA, ECDSA/ECDH, AES-GCM/wrapping, SHA-256/384, HMAC, and random generation.
- Token/key lifecycle, role-separated management, persistent PIN retry limits, and audit intent/completion.
- Opt-in private P1 partitions and fresh-store P2 logical key identities, finite RSA/ML-DSA sign grants, console administration and complete cold recovery; [P2 guide](docs/content/key-permissions.md) and [load/failure qualification](docs/content/p2-load-qualification.md).
- age-encrypted quiesced backup and authenticated staged restore, preserving current management/audit state.
- Latency, token-unavailable, session-limit, audit-outage, and restart drills.
- Offline searchable documentation: six navigation groups, separate developer/operator paths, labs, architecture, threat model, API, decisions, evidence, and hardware migration.

## Planning state

P1 membership/application identity and a bounded P2 sign-only prototype are implemented and tested on disposable storage. General per-key permissions, quorum/recovery custody, opt-in secure external access, production migration and qualified failover remain planned. The current lab stays local and single-instance. The management API and cryptographic interface remain separate; a general HTTPS crypto API is an open design choice, not an existing endpoint.

See the [roadmap](docs/content/roadmap.md) and [HSM evolution plan](docs/content/hsm-evolution.md) for alternatives, acceptance gates and the preservation/rollback contract. The roadmap distinguishes tested prototypes from remaining production gates; it does not activate them in the working lab or claim HSM parity. New milestones will ship matching guides, labs and evidence.

## Explicit limits

This simulator does not provide physical tamper resistance, hardware entropy guarantees, host-admin isolation, certification, forensic zeroization, clustering, or quorum. ML-KEM and ML-DSA are implemented through the gateway; consult the PQC evidence for qualified profiles. Quorum and replication remain planned.

The pinned engine's RSA-OAEP profile accepts **SHA-1/MGF1-SHA1 with an empty label only**. The transport contains a documented AES wrapping and strict PQC parameter serializer patch to pinned p11-kit revision b4e0b5ac. Consult [capability coverage](docs/content/coverage.md), [the software boundary](docs/content/limits.md), and [decisions](docs/content/decisions.md).

## Project map

`gateway/` owns the native boundary; `internal/control/` owns management/policy/persistence/recovery; `internal/p11/` owns isolated management workers; `cmd/` provides service/CLI; `web/` provides the console; `deploy/` and `scripts/` provide deployment/build/qualification; `examples/` provides application workflows; `docs/content/` is the documentation source and `docs/site/` its generated offline output.

P2 uses a read-only `file-object-ref-v1` vendor metadata extension to the pinned SoftHSM source, without changing cryptographic primitives or token-file format. It is not standard `CKA_UNIQUE_ID`. Run `python3 tests/qualify_keys.py --context kind-agent-platform` for the disposable functional/recovery profile.

The vendored PKCS#11 header retains its upstream license. Dependency notices and source versions are documented in `THIRD_PARTY.md`.

## Post-quantum learning path

Use [the PQC developer guide](docs/content/pqc.md), [operator runbook](docs/content/pqc-operations.md), and [runnable lab](docs/content/lab-pqc.md). Run `make qualify-pqc` during exclusive lab access. The legacy interface remains available; KEM operations use the enforced PKCS#11 3.2 subset. Existing policies require explicit enablement. Exact source revisions and checksums are in `deploy/versions.env`.

## Probe algorithms

Run `make probe` for live capabilities, visible key types and retained usage with readable classical/PQC names. Use `./scripts/probe-local.sh --json` for JSON, or `--token SERIAL` for an explicit private/secret metadata read with a hidden PIN prompt. The console has an **Algorithm probe** view. See [the guide](docs/content/probe.md) for inventory scope, buffer queries, legacy evidence and qualification.

## Standalone external probe

`make external-probe` builds `bin/hsm-probe`, an independent, standard-library-only HTTP(S) client. Run with `--credential-file PRIVATE_FILE` or `--credential-stdin`; use `--json` for metadata exports. It needs no Kubernetes, PKCS#11 module, database or server code at runtime. See [the external-client guide](docs/content/external-probe.md) for examples and evidence boundaries.

After individual onboarding, persist the credential reference with `./scripts/labctl configure --credential-file PRIVATE_FILE`. Status, audit, probe, monitoring and diagnosis reuse the context-bound `.lab/management-profile.json` across terminal sessions and reboots. The profile contains no credential value; configured errors do not fall back to bootstrap. See [onboarding implications and recovery choices](docs/content/onboarding.md).

The console’s **Reminders** page tracks token user-PIN and management-credential rotation dates with configurable advance warnings. `make reminders` reads your personal schedule. See [rotation reminders](docs/content/reminders.md) for privacy, cached/offline behavior and optional desktop scheduling.


## Witnessed audit rehearsal

The opt-in `witnessed-audit-v1` profile adds a separately held signed checkpoint service and an independent export verifier. Follow the [P3 guide](docs/content/witnessed-audit.md) for the disposable Kubernetes rehearsal, remote TLS deployment template, outage/cleanup contracts, observer checkpoints and offline administrator recovery. Fresh stores and explicit unpartitioned [existing-store enrollment/full recovery](docs/content/audit-adoption.md) have bounded local qualification. Recovery requires the original witness and complete independent journal. Combined P1/P2 adoption/recovery and independent remote acceptance remain gated. The normal working lab keeps local audit mode. Host administrators remain trusted, and physical tamper protection remains a hardware assurance.


## Continuous audit retention

`make retention-tools` builds `bin/hsm-retain`. Run it separately from an enrolled unpartitioned HSM using an individual auditor credential, pinned witness observer configuration and dedicated private custody directory. `serve`, `once`, `status` and `export` provide asynchronous verified copying, monitored lag/staleness/storage failures and strict recovery JSONL. See [the operator/developer guide](docs/content/audit-retention.md). A missing tail still blocks recovery. Installing this release does not enroll or activate a collector for the existing local-audit lab.


## Secure read-only scanner API

The opt-in [scanner profile](docs/content/secure-scanner.md) provides TLS 1.3/mTLS, dedicated certificate-bound finite machine credentials, three read scopes, bounded requests and witnessed result release. `hsmctl scanner` saves credentials before activation and manages rotation/revocation; `hsm-probe --client-cert FILE --client-key FILE` verifies scans without Kubernetes or a native module. Its separate OpenAPI is `docs/scanner-openapi.json`. The working store and listener defaults remain unchanged until explicit witnessed enrollment and scanner deployment.


## Working-lab activation preparation

The [activation plan](docs/content/activation-plan.md) records the fresh encrypted working-store backup, isolated recovery proof, custody/ownership choices and ordered audit/retention/scanner gates. Preparation preserves keys/PINs and leaves the working lab in local audit mode with its scanner disabled. Actual witness binding, off-device custody and endpoint activation require their separately reviewed steps.


## Startup supervision and activation preflight

`./scripts/labctl preflight --stage startup|activation|operations --json` reports separate readiness without enrolling or changing the working store. Optional private profiles bind original source/witness PVCs, public pins and collector references. Witness-first startup, owned-child restart, safe stop and one-shot boot templates are described in [the guide](docs/content/supervision-preflight.md). The existing local lab keeps its default mode until an explicit reviewed profile/activation.


Read-only operational checks: `./scripts/labctl health --json`. See [operational acceptance and alerts](docs/content/operational-acceptance.md) for safe notification attempts, non-installing startup drafts, synthetic failure/network evidence and pending owner gates. These commands do not enroll the working lab.
