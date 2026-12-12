Blurb: Qualify P2 signing permissions under concurrent use, verify unaffected keys after access loss, and inspect reproducible load/failure receipts.

<span class="status implemented">IMPLEMENTED · TESTED · BOUNDED P2 LAB PROFILE</span>

## What this profile establishes

This profile exercises the opt-in [P2 sign-only boundary](key-permissions.html) in a **new disposable Kubernetes namespace**. It measures RSA-2048/SHA-256 PKCS#1 and ML-DSA-65 signing at 1, 8 and 32 independent client processes, with ten operations each. Both workflows verify signatures outside the HSM and reject changed messages. It does not authorize additional algorithms or key lifecycle operations.

Permission-change cases hold 32 victim clients while eight clients using another key on the **same endpoint** and eight clients on a separate owner's endpoint remain connected. Every continuity client verifies one signature before acknowledgement and ten afterward. The victim and surviving keys share a token PIN and readable label; authorization must come from logical identities and grants.

The [HTML evidence table](assets/p2-load-report.html) and [JSON receipt](assets/p2-load-report.json) preserve one local run. CI uploads a separate receipt for its exact commit and platform. The historical [P1 report](p1-load-qualification.html) describes a different profile and resource envelope.

## Declared scope and gates

The version-controlled profile is `tests/profiles/p2-lab.json`:

| Setting | Declared laboratory gate |
| --- | --- |
| Workflows | RSA-2048/SHA-256 PKCS#1 and ML-DSA-65 signing |
| Measured concurrency | 1, 8, 32 independent client processes; 10 operations each; six complete cohorts |
| Failure barrier | 32 victim + 8 same-endpoint + 8 peer-endpoint connections |
| HSM target | 2 CPU cores, 1 GiB memory |
| Each separate generator container | 2 CPU cores, 2 GiB memory |
| P99 native API workflow | At most 5000 ms; provisional gate, not a production SLA |
| Cohort deadline | 180 seconds |
| In-flight fault injection | 2000 ms; output call is already initialized and sized before release |
| Permission acknowledgement | At most 30 seconds |
| Cleanup | At most 10 seconds; no active calls, sessions, provider children or zombies |
| Post-cohort resource growth | At most 64 MiB cgroup memory and eight Go goroutines above baseline |
| Pod recovery | At most 120 seconds |

Native workflow latency includes signature initialization, buffer-size query and output retrieval through the gateway. Key discovery, login and attribute checks are setup. Independent verification is outside the native timer and inside verified-workflow throughput. First-use effects can appear in the first operation. Nearest-rank P95/P99 with ten samples are effectively the maximum; these are not confidence intervals. The audited runtime sampler runs every 0.5 seconds and contributes to the workload.

This is a bounded laboratory profile, not sustained capacity, a tenant-isolation certification, a hardware comparison or full P2 production promotion. The 48-connection barriers do not qualify 48 distinct application workers. The separate [P2 witnessed recovery profile](p2-witness-recovery.html) has local functional evidence; this load receipt does not measure combined witnessed capacity. Go/Java P2 clients, broader permissions, storage/host power-loss durability, independent remote witness operation and migration remain separate gates.

## Failure and isolation cases

For **each signing algorithm**, the harness tests:

1. Per-key revocation after operations initialize.
2. Revocation and reissue before old operations resume; the changed epoch must deny those operations.
3. Service-confirmed grant expiry before old operations resume; renewal occurs only after all 32 are denied.
4. Revocation while signing output calls are delayed in flight. At least eight pending `C_Sign` audit intents and eight active calls must be observed before mutation; those exact intents must later show pre-execution denial.
5. Logical retirement. Old engine objects remain, but no further use is authorized; a replacement gets a new identity.

Each case requires 32 numeric `CKR_ACTION_PROHIBITED` (`0x1b`) failures, zero successful victim operations, logical-key denial attribution and clean session closure. Expiry is checked before renewal so a changed epoch cannot mask missing expiry enforcement. The same-endpoint and peer-endpoint workloads must each verify **80 signatures after acknowledgement**, in addition to eight before it. This distinguishes per-key access loss from stopping an entire application worker.

A separate 32-client stale-attribute test confirms that a cached handle cannot continue reading metadata after revocation. Fresh discovery compares exact grant sets and excludes the separate owner's objects despite a shared token PIN. A new initialization is required after renewed access; close/reopen a session whose backend operation remains initialized after a denied call.

Thirty-two clients per algorithm also attempt attribute change, copy, destruction, import with a reused selector, wrapping, unwrapping, derivation and arbitrary key-pair generation. All eight must return `0x1b`, even while the disposable lab's general import/extractability toggles are enabled. Protected private attributes remain unavailable. Toggles are reset before permission-change tests.

Global outages have a different contract: a **simulated audit outage** and an **actual private policy-socket removal** must deny all 32 initialized operations. They do not claim unaffected keys remain available. Pod recovery must preserve logical IDs, public fingerprints, selectors and retirement state, invalidate native admission, and require explicit readmission before independently verified signing resumes. These checks complement the separate [complete cold-recovery qualification](platform-recovery.html); this load profile does not perform live backup cutover.

## Developer: reproduce the profile

From the checkout, build and load the local images using your selected cluster context. The source gate needs the development toolchain described in the [developer path](developer.html); the host qualification harness uses Python standard libraries and kubectl:

```sh
./scripts/build-images.sh
kind load docker-image hsm-lab/server:local hsm-lab/client:local --name agent-platform
make check
python3 tests/qualify_key_load.py --context kind-agent-platform
```

Use the matching kind cluster name/context on your machine. The saved context shortcut is `make qualify-p2-load`; it reads `.lab/kube-context`. The harness creates only its own `hsm-p1-key-load-*` namespace with separate PVC/socket volumes, synthetic credentials and PINs. It does not use the working lab's management profile or mount its PVC. Shared cluster contention remains possible; choose a suitable lab window.

Expected: six `MEASURE P2` lines, the complete permission/outage/cleanup groups, a `PASS` receipt at `outputs/p2-load-qualification.json`, and deletion of the owned namespace. Missing clients, unexpected errors, unverified signatures, incomplete fault coverage, missing telemetry, resource violations or stale success make the command exit nonzero and retain a `FAIL` receipt. Partial evidence never becomes PASS.

Generate a portable offline report bundle from any receipt:

```sh
python3 scripts/render_load_report.py outputs/p2-load-qualification.json outputs/p2-load-report.html
```

The receipt contains source/profile hashes, image identities, OS/architecture, resource measurements, sample counts, return codes, acknowledgement times, continuity counts, cleanup and limitations. It excludes PINs, credentials, signatures, private key material and plaintext request templates. Inputs reach generators through stdin, never command arguments. Error diagnostics retain classes/return codes without secret-bearing exception text.

## Operator: interpret results and recover

A permission acknowledgement marks the start of the post-change assertions. Expiry acknowledgement time includes the intentional wait for the service-confirmed deadline; it is not API latency. It does not undo effects completed earlier. In-flight tests prepare initialization and size queries first, then release only the output call into the injected delay. They retain the pending audit IDs and require every observed intent to resolve as a denial before execution. Missing or completed intents fail qualification. Rejected finalization leaves an initialized backend operation until session closure. Transport failure during a global outage is recorded separately from a per-key policy denial.

Use authenticated `GET /api/v1/runtime` for active calls, sessions, registered workers, child processes, zombies, cgroup memory/CPU and policy readiness. Use `GET /api/v1/audit` for recent logical-key outcomes; its current view is bounded to 250 events, so the harness captures denial attribution before releasing continuity traffic. The receipt is not a full audit export or an externally witnessed integrity proof.

If a run fails, inspect `failures`, `measurements`, `faults` and `cleanup` in its receipt. Do not raise thresholds after a failure and relabel the same run as qualification. Diagnose the failure, retain meaningful failed evidence, fix the cause and rerun the complete profile. The harness resets ordinary exercises in its disposable instance and removes its namespace on exit; namespace cleanup failure makes the receipt FAIL. Never reset the working lab to repair a disposable test.

The existing working deployment remains in its current access model. This profile is not permission to enable P2 on existing storage, change PINs/credentials, publish external listeners or increase replicas against a shared SoftHSM/SQLite store.


## Recorded local qualification

The recorded ARM64 run passed **19 acceptance groups**, six measured cohorts and 13 permission/outage cases. Its worst measured P99 was **540 ms** against the predeclared 5000 ms laboratory gate. Cleanup was observed within the 10-second gate, and pod recovery took about 34 seconds against 120 seconds. These values describe the linked source/image-bound receipt, not a capacity SLA or an improvement claim against another run.


## Earlier CI evidence and barrier revision

The [earlier CI receipt](assets/p2-load-ci-before-barrier.json) remains **FAIL**. It passed all six measured cohorts and preceding permission cases, then failed an in-flight denial assertion. Its 200 ms multi-call benchmark barrier did not retain per-client outcome counts, so it cannot establish whether the failure was an unexpected return code or completion before acknowledgement. It is not relabelled as a gateway vulnerability or a passing qualification.

Profile `p2-sign-only-load-lab-v2` prepares signing initialization and buffer sizing before release, uses a declared 2000 ms fault delay, and observes exact pending signing intents. Those intents must resolve to pre-execution denials. Safe completed/error/cleanup counts are retained for each barrier even when validation fails. The zero-success requirement, exact per-key denial code and performance/resource limits are unchanged.


## Report styling and offline export

The default renderer writes the HTML and `hsm-load-report.css` together. Keep both files in the same directory when copying the offline bundle. The published site uses the bundled stylesheet under its existing `style-src self` policy; no runtime CDN or inline style permission is needed. For a single file opened offline, append `--standalone` to the render command. That export embeds CSS and is intended for file-based viewing, rather than publishing behind the lab's strict content-security policy.
