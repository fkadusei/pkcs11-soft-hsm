Blurb: Check activation readiness without changing the store, and supervise existing witness/collector dependencies with safe reboot/start/stop ordering.

<span class="status implemented">IMPLEMENTED AND TESTED · OPT-IN LOCAL SUPERVISION</span>

## Contract and preservation boundary

`labctl preflight` reads deployment/storage/image metadata, current credential access and configured dependency evidence. It does not start/stop workloads, create a cluster, enroll a store, rotate credentials/PINs, edit policy, initialize a token or open the age recovery identity. A requested output is a new private metadata report. Authenticated source GETs retain their ordinary metadata audit, and fresh witness queries sign a nonce-bound observation; those observations may advance metadata history without changing source authority or keys.

The working lab keeps its existing local-audit mode and disabled scanner listener. No supervision profile, login agent or new witness/collector identity is installed automatically. Enrolling/activating the real store still follows the [reviewed activation plan](activation-plan.html). A configured dependency profile is not authorization to perform enrollment.

## Three separate readiness gates

```sh
./scripts/labctl preflight --stage startup --json
./scripts/labctl preflight --stage activation --json
./scripts/labctl preflight --stage operations --json
```

| Gate | Meaning |
| --- | --- |
| `ready_for_startup` | Existing cluster, original Bound storage and required image caches are available. Witnessed mode additionally needs its explicit profile and verified pinned witness. |
| `ready_for_enrollment` | Current source is local/unpartitioned, idle and healthy; staging has a fresh signed witness genesis, finite auditor access, matching ciphertext/custody metadata and explicit owner custody review. This is an observation, never an enrollment action. |
| `ready_for_operations` | Current source/credentials are healthy. A witnessed profile additionally needs current source-prefix proof, a live owned collector and healthy recent custody within its configured lag budget. |

The process exit code follows the selected stage; default is `activation`. A ready local lab can therefore pass startup/operations while activation exits nonzero because no dependency profile/custody acceptance exists. JSON names each blocked check. Reports omit usernames, token selectors, credential values and private paths. Missing image reports include only node/image references needed for correction.

Save a report without overwriting an old one:

```sh
./scripts/labctl preflight --stage activation --json --output "$PREFLIGHT_REPORT"
```

The report is mode `0600`. It is a dated observation, not an approval token. Recheck immediately before maintenance. Recovery-material checks compare ciphertext against its private receipt and inspect identity-file presence/permissions; they do not decrypt it or prove off-device custody. Actual recovery remains a separate rehearsal.

## Catch unloaded images before maintenance

```sh
./scripts/labctl preflight --stage startup \
  --helper-image "$PINNED_SERVER_IMAGE" --json
```

Required deployment/init-container images and additional helper images must be present on every Ready local node. On kind, the checker validates the node's cluster label and reads containerd image names with `ctr images list`; kubelet image metadata may be absent. It does not pull/import/tag an image, execute engine code or start Docker. On Docker Desktop, unavailable image-cache evidence blocks readiness rather than assuming success.

The [platform backup wrapper](platform-recovery.html) now invokes this cache check before stopping the source, and restore checks its selected image before creating new storage. An unloaded or unverifiable image fails before scale-down. Load the reviewed image deliberately, then re-run preflight. This prevents the pinned-helper alias error encountered during earlier preparation.

## Explicit supervision profile

Copy `deploy/supervision/profile.example.json` into an owner-only directory and set the file mode `0600`. Replace all placeholders with reviewed values. The profile binds the context/namespace and both original PVC UIDs; it also names an independently delivered witness stream/public pin, private observer configuration, collector configuration/dedicated custody path and local health ports. It supports the existing local kind/Docker Desktop single-writer layout.

The observer configuration must use `https://127.0.0.1:WITNESS_LOCAL_PORT`, include that IP in its trusted server certificate and reference the original observer credential. The collector uses the selected `http://127.0.0.1:WEBSITE_PORT` with explicit loopback allowance and the same observer configuration. Its source identity must be an active **finite auditor**, not a human administrator. Store writer/signing credentials remain under their original HSM/witness custody rules.

The profile contains references and public pins, not secret values. Never use the source PVC as witness storage. Keep collector bodies/configuration outside HSM mounts. `custody.reviewed` and `off_device_confirmed` are operator attestations, not automated transfer or proof of remote ownership. False/missing custody acceptance blocks enrollment readiness. Local same-laptop ownership remains simulated.

Inspect a draft without saving it as startup configuration:

```sh
./scripts/labctl preflight --profile "$SUPERVISION_PROFILE" --stage activation --json
```

Only after the source is explicitly enrolled and its deployment has the original `HSM_AUDIT_WITNESS_CONFIG`, select the profile for startup:

```sh
./scripts/labctl configure-supervision --profile "$SUPERVISION_PROFILE" --context "$HSM_CONTEXT"
./scripts/labctl start --context "$HSM_CONTEXT"
```

Configuration saves only a private context-bound reference/digest. It performs no deployment or source-authority change. A saved profile edit fails visibly; review and explicitly configure the new digest. Changing a running supervisor's profile requires stopping its owned connections first. Startup refuses to use a witnessed profile to silently convert a local store.

Build the check/runtime tools before use:

```sh
make audit-tools retention-tools
```

The verifier's `hsm-audit --head --witness-config FILE` authenticates a fresh pinned checkpoint without reading an export or saving state. `hsm-retain check --config FILE` verifies finite auditor access, the independently pinned head and a matching source prefix without opening/creating its database. The explicit `--unbound-source` staging check validates access and witness before enrollment and reports prefix verification pending; it is not an operations gate.

## Startup, recovery and shutdown ordering

1. `start` resumes only the selected existing local cluster. It never creates/replaces missing cluster storage.
2. Source PVC/image identity checks run before source scaling. An occupied unmanaged website port is refused before workload changes.
3. A configured witness's original PVC and images are checked. Only its existing deployment can scale to one. Fresh pinned TLS verification must succeed before the HSM is started.
4. The owned supervisor keeps the website and witness loopback tunnels connected. It starts its collector only after the source API is available.
5. Unexpected owned collector/tunnel exits are restarted using live child-process objects. Cached PIDs never authorize killing an unrelated process. Witness/profile/storage changes degrade readiness or stop supervision without resetting policy or rebinding identity.
6. `start` succeeds only after the configured witness/collector supervision is ready. Repeated start retains one owner. `status` rejects stale dependency observations or a dead/foreign owner.

```sh
./scripts/labctl status --json
./scripts/labctl stop
./scripts/labctl start
```

Stop terminates only owned collector/tunnel children and scales the source to zero. It retains both PVCs and leaves witness durable state running. `--website-only` stops owned connections/dependency children while leaving the source workload in place. A later explicit start recreates those connections. Logs are private in the selected state directory: supervisor, website port-forward, witness-forward and collector logs. No failure exercise or credential is reset automatically.

Collector copying remains asynchronous. Supervisor readiness is an operator gate; it is **not a new native admission barrier or zero-loss replication policy**. A shutdown can leave final source events ahead of retained bodies until restart/catch-up. Witness outages still enforce the existing critical-operation denial, and missing-tail recovery still fails. Preserve both source and external evidence and inspect uncertain outcomes before retrying mutations.

## Reboot/login integration — opt in

```sh
./scripts/labctl boot --context "$HSM_CONTEXT" --wait-seconds 300
```

`boot` waits for Docker, then runs the same safe start path against existing resources. If Docker does not become available, it exits without creating/scaling workloads. It does not launch Docker Desktop, rebuild/import images, issue credentials or reset a cluster. The private-cluster qualification tests this command from stopped services; it does not reboot your laptop or install an OS agent.

Reviewed templates are provided at `deploy/supervision/hsm-lab-start.service.example` (systemd user service) and `deploy/supervision/org.hsm-lab.start.plist.example` (macOS login agent). Replace `__REPO__`/`__CONTEXT__`, inspect file ownership/environment and install only through your chosen user service manager. They run an explicit one-shot boot action, not a perpetual restart loop that would undo an intentional stop. Automatic OS installation and intended-environment login verification are outside this change. The working laptop receives no new boot agent merely by updating the code.

## Failure diagnosis and recovery

| Observation | Response |
| --- | --- |
| Image missing/cache unknown | Preload the reviewed tag/digest on eligible nodes; repeat preflight before maintenance |
| Source/witness PVC UID differs | Stop and investigate original storage; never recreate or accept the new UID silently |
| Witness wrong pin, unavailable or non-genesis for enrollment | Restore the original endpoint/identity or stage a genuinely fresh reviewed stream for first enrollment; never reset an enrolled stream |
| Collector authentication expired/revoked | Use the existing staged credential lifecycle; update the private reference; supervision does not rotate it |
| Collector process exited | Owned supervision restarts it, verifies retained continuity and reports health; a foreign occupied health port is refused |
| Dependency profile changed/unreadable | Stop owned connections, review the profile and explicitly configure/restart; no fallback/retargeting |
| Cached state says ready but owner is dead/stale | Treat readiness as false; inspect the process supervisor and private logs |
| Missing backup/key metadata or custody acknowledgement | Finish the preparation/custody review; do not mistake permissions checks for decryption proof |

A signature-verified witness head proves checkpoint consistency, not independent administrative ownership. The preflight cannot establish actual firewall/CNI enforcement, remote custody, OS notification delivery or physical assurance. Those acceptance items remain explicit in the activation plan.

## Qualification and cleanup

Use the [private-context audit rehearsal](witnessed-audit.html#run-the-disposable-kubernetes-rehearsal) and run before its cluster cleanup:

```sh
KUBECONFIG="$AUDIT_PRIVATE/kubeconfig" python3 tests/qualify_audit.py \
  --context "kind-$AUDIT_CLUSTER" --hsm-image hsm-lab/server:audit \
  --client-image hsm-lab/client:audit --witness-image hsm-lab/witness:audit \
  --supervision --output outputs/supervision-qualification.json
```

The variant uses isolated lifecycle state/namespace/binary references and synthetic credentials. It tests preflight non-mutation, witness-first ordering, idempotent start, missing images, actual owned-child crash recovery, outage degradation/recovery, safe stop and boot, original PVC/stream continuity and protected native-key operation. It removes its namespace, private host children and temporary credentials. Delete only the cluster created by the rehearsal procedure. No working-lab witness/collector or boot-agent configuration is installed.

The [local ARM64 receipt](assets/supervision-qualification.json) records **16 passing acceptance groups**, selected source/image fingerprints and namespace/private-cluster/context cleanup. The [working-lab read-only receipt](assets/working-preflight-qualification.json) records startup readiness, blocked unconfigured enrollment, missing-image rejection, unchanged metadata/profile references and verified existing protected-key operation. CI repeats the disposable suite on AMD64 with its own exact-commit receipt. No working profile or boot agent was installed. Host tests additionally cover wrong profiles/PVCs, no fallback on edited configuration, unavailable Docker, ciphertext-only metadata checks, process ownership and unloaded-image refusal before backup scale-down.


## Prepared working-lab draft

The [recorded staging procedure](activation-plan.html#recorded-dependency-staging-and-refreshed-recovery) provides a private draft bound to the source/witness PVCs and the refreshed backup selection. Inspect it with `--profile` only. It is not saved as the source startup selection: the source remains local, collection stays off, custody attestations remain false and `collector_verified_catchup` awaits future enrollment. The temporary staging tunnel is separate from the optional owned dependency supervisor. Do not select the profile or start a collector against the unenrolled source.


## Operational health and owner acceptance

Use [operational acceptance and alerts](operational-acceptance.html) for read-only health, sanitized/deduplicated notification attempts, private non-installing startup/health drafts and synthetic network-enforcement qualification. Actual desktop display, host-job registration, login/reboot and off-device custody remain explicit owner gates. The working source stays in local audit mode and the collector stays off until separately accepted enrollment.


The [authorized macOS acceptance](operational-acceptance.html#authorized-macos-startup-job-acceptance) now records a temporary synthetic startup job running and being removed, with the working source preserved, plus owner-confirmed interactive desktop delivery. Generated drafts pin their selected port. Permanent job installation, actual login/reboot, unattended delivery and off-device custody remain separate gates.
