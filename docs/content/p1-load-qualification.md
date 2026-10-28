Blurb: Reproduce the bounded 1/8/32-client P1 profile, interpret measurements honestly, and verify cleanup and access loss under failure.

<span class="status implemented">IMPLEMENTED · LAB QUALIFICATION PROFILE</span>

## What is being qualified

This slice adds a reproducible load/failure harness, authenticated runtime telemetry and automatic worker/session cleanup. The harness uses **new disposable storage**, one partition with two separately mounted application endpoints, synthetic identities/PINs and real protected RSA/AES/ML-DSA/ML-KEM keys. It never mounts the working lab's PVC or uses its management credential.

The profile tests 1, 8 and 32 **independent client processes on one admitted application endpoint**. It does not establish capacity for 32 application workers, unrelated tenants, all mechanisms, large payloads, a long-running soak or production workloads. Socket custody and trusted Kubernetes administration remain the [P1 membership boundary](partition-membership.html). P1 production promotion, central federation, per-key permissions and remote native transport are still separate gates.

Read the [standalone measured report](assets/p1-load-report.html) and its [JSON receipt](assets/p1-load-report.json). Those contain the actual environment, image/source identities, sample counts, measurements, checks and declared limits. CI produces a separate receipt for its exact commit and platform; local and CI results are not merged into a hardware performance claim.

## Declared laboratory profile

The version-controlled source is `tests/profiles/p1-lab.json`. These gates were selected before measurement and are deliberately **provisional lab limits**, not an HSM SLA or adoption budget.

| Property | Declared gate |
| --- | --- |
| Concurrency | 1, 8, 32 client processes, all four workflows |
| Iterations | 10 verified workflows per client: 1,640 measured logical workflows in total |
| HSM container | 2 CPU cores and 512 MiB memory limit |
| Generator container | Separate 2-core / 2-GiB limit; includes Python/OpenSSL verification overhead |
| Native workflow P99 | At most 5,000 ms in every required cohort |
| Cohort completion | At most 180 seconds |
| Cleanup | Within 10 seconds: zero active calls/sessions/zombies, expected leaders only, no extra live processes |
| Churn | 20 abrupt-disconnect/revoke/readmit cycles |
| Post-churn growth | At most 64 MiB cgroup memory growth and eight extra Go goroutines versus the recorded baseline |
| Gateway recovery | Acknowledgement within 30 seconds; admission remains explicit |
| Pod recovery | Ready connection within 120 seconds; preserved keys/attributes verified |
| Authorization/failure correctness | No stale successful finalization after fault acknowledgement; no unexpected normal-workload errors |
| Coverage | All 12 cohorts and required container-cgroup-v2 metrics; missing data cannot produce PASS |

Requests use a fixed 25-byte synthetic message. No untimed warm-up signature is performed: library initialization, discovery, login and lookup are setup, while first-use provider work can remain in the first measured operation. These short samples are functional load evidence, not a statistically strong capacity study.

## Workflow and timing definitions

| Workflow | Timed native API work | Verification |
| --- | --- | --- |
| RSA-2048 | SHA-256/PKCS#1 v1.5 signing | Independent Python cryptography verification |
| AES-256-GCM | Encrypt and decrypt with a fresh nonce | Plaintext round trip; baseline classical suite separately covers independent AES verification and tag rejection |
| ML-DSA-65 | Signing | Independent OpenSSL verification |
| ML-KEM-768 | Encapsulation, decapsulation and two protected-secret HMAC confirmations | Matching confirmation without exporting either secret; baseline PQC suite separately covers OpenSSL interoperability and tampering |

The generator records native **API workflow latency**, including binding/transport/gateway costs. Independent signature verification and normal object cleanup are outside that timer. End-to-end verified workflows/second includes those costs, so it is not raw engine throughput. Different workflows contain different numbers of calls and are not primitive-equivalent.

P50/P95/P99 use nearest-rank percentiles. With ten samples at one client, P95 and P99 effectively equal the maximum. Percentiles are not confidence intervals. Setup time and generator CPU/max-RSS are reported separately. Target telemetry is sampled through an **audited API every 0.5 seconds**; its overhead is part of the run. Co-scheduling, filesystem and virtualization affect results. We do not infer a speed improvement by comparing the pre-fix diagnostic with the final run.

## Runtime telemetry

`GET /api/v1/runtime` requires a management read role and, in P1 mode, active partition membership. It reports versioned metadata:

- Runtime OS/architecture/Go version, Go goroutine count and process/zombie counts.
- Container cgroup-v2 CPU usage/quota, current/peak/limit memory and task count.
- Active calls, pending opens, tracked sessions/provider count and policy-socket readiness.
- P1 registered worker names, leader PIDs and counts of live/zombie group processes.

It reads fixed kernel metadata files. It does **not** read/return process command lines, environments, PINs, credentials, private key material or raw templates. PIDs are transient diagnostics, not durable authority. Summed process RSS can double-count shared mappings; cgroup memory also includes cache/kernel charges and is the profile's actual memory gate. A partial/unsupported metric view is labelled and cannot qualify this profile. No Kubernetes metrics-server is required.

```sh
bin/hsmctl --url http://127.0.0.1:18084 --token-file /private/path/partition-admin.key request GET /api/v1/runtime
```

The same endpoint works for observation in the default lab with its configured individual credential. The `workers` array describes P1 application groups; it is empty for the legacy default gateway. A healthy control plane does not mean a particular grant, PIN or key is usable. Policy-socket failure now makes transport readiness fail rather than leaving a misleading healthy result.

## Failure exercises under load

The harness prepares 32 independent sessions and multipart RSA operations, waits at a barrier, injects a fault, waits for acknowledgement, then releases finalization. Every post-acknowledgement call must fail. It exercises:

- Grant, membership and credential revocation.
- An actual worker-leader SIGKILL and deterministic retirement/readmission.
- Simulated audit outage, clearly distinguished from physical database failure.
- Gateway restart and idle grant expiry.
- Actual private policy-socket removal, followed by full pod restart.

A second owner completes 400 independently verified signatures while the first membership is revoked. This proves bounded owner isolation under concurrent work, not general multi-tenant performance. A separate 32-way open test admits exactly eight sessions under a configured cap of eight. Injected latency is measured and reset. Following pod recovery, all four workflows run again and protected persistent attributes are compared.

Actual filesystem/database failure is not created by corrupting the working lab. Existing unit tests cover a closed audit database and fail-closed policy leases. Witnessed audit integrity, storage durability under power loss, host failure and long-term RTO/RPO are not established by an audit-outage simulation.

## Cleanup defects found and fixed

The initial instrumented run completed its 12 cohorts but failed the first disconnect/revoke cleanup: no provider remained, yet management still counted one session. A subsequent 32-client revocation diagnostic found **seven zombie children** after termination. These failed observations are retained as evidence, not relabelled PASS.

The fixes are structural:

1. Session tracking reaps exited/zombie providers and records process start ticks so PID reuse does not preserve an old session count. Status/runtime reads also prune transient accounting.
2. The Linux daemon adopts/reaps orphan descendants. It tracks every managed `exec.Cmd` child under a shared lock and never steals those waits from Go's normal process lifecycle.
3. A P1 retirement loop removes idle expired/invalidated/dead workers, without renewing grants or relaxing admission. It uses the existing non-root process and dropped-capability deployment.

No authority schema or engine/key format changes are needed. Cleanup does not promise forensic erasure or cancellation of effects already executed. Existing unresolved-outcome and inspect-before-retry rules remain in force.

## Run it safely

Build/load the local images, select the existing context explicitly, then run:

```sh
./scripts/build-images.sh
kind load docker-image hsm-lab/server:local hsm-lab/client:local --name agent-platform
make check
python3 tests/qualify_load.py --context kind-agent-platform
```

Use the matching context/kind name for your machine. The harness creates a unique `hsm-p1-load-*` namespace with its own claim, sockets and synthetic credentials. It temporarily uses the declared resource limits only there. The working `hsm-lab` claim and access settings are not targets. Shared-cluster contention is still possible; choose a suitable lab window.

Expected: 12 `MEASURE` lines, 14 passed load/failure groups and a `PASS` receipt at `outputs/p1-load-qualification.json`, followed by deletion of the owned namespace. Any incomplete cohort, unexpected error, post-ack success, missing metric, cleanup failure or exceeded gate makes the command exit nonzero and retain a FAIL receipt. Secret values are excluded from reports.

For bounded diagnosis only:

```sh
python3 tests/qualify_load.py --context kind-agent-platform --measure-only --output outputs/p1-measurement-only.json
python3 tests/qualify_load.py --context kind-agent-platform --failure-only --output outputs/p1-failure-diagnostic.json
```

Those report `MEASUREMENT_ONLY` / `DIAGNOSTIC_ONLY`, never qualification PASS. Partial runs are not the CI gate. Generate a portable offline report bundle from a receipt:

```sh
python3 scripts/render_load_report.py outputs/p1-load-qualification.json outputs/p1-load-report.html
```

## Developer/operator response

A forced disconnect, revoke or worker crash ends sessions and ephemeral objects. Discard handles and reconnect only after explicit authorized admission. Expiry/revocation cleanup runs automatically; it does not restore permission. Pod restart preserves keys and authority metadata but revokes running grants. Policy-socket removal requires the documented restart, not a raw engine connection or TCP fallback.

Use the runtime metadata and [diagnostic tools](observability.html) to distinguish an unavailable broker, invalid authority, session cap and slow operation. A failed acknowledgement may follow an executed operation; inspect audit before retrying mutations. The fault barriers prove rejection of later finalization, not cancellation or exactly-once execution.

## Qualification boundary and next gate

This profile is an implemented/tested **laboratory operating envelope**, not full production P1 promotion. It does not establish sustained soak behavior, 32 distinct admitted applications, remote workload identity, CNI enforcement, hardware assurances, all SDKs/mechanisms, central membership or per-key ACLs. Retain explicit source/image/profile fingerprints and repeat on the intended deployment before adoption. Agree production budgets with that environment rather than treating these provisional thresholds as a product promise.

Kernel references: [subreaper semantics](https://www.man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html) and [cgroup-v2 resource accounting](https://www.kernel.org/doc/html/v6.12/admin-guide/cgroup-v2.html).


## Report styling and offline export

The default renderer writes the HTML and `hsm-load-report.css` together. Keep both files in the same directory when copying the offline bundle. The published site uses the bundled stylesheet under its existing `style-src self` policy; no runtime CDN or inline style permission is needed. For a single file opened offline, append `--standalone` to the render command. That export embeds CSS and is intended for file-based viewing, rather than publishing behind the lab's strict content-security policy.
