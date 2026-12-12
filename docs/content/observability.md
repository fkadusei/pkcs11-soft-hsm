Blurb: Gather useful evidence without copying keys, credentials, Secrets, or the token store into a support bundle.

## Start with status

```sh
make status
```

Check the reported context, Docker/API availability, workload readiness, persistent storage, website connection, and current application faults. A ready HSM with an unreachable local port usually needs its laptop-side connection restarted, not a token reset or a new deployment.

## Collect a diagnostic bundle

```sh
make diagnose
```

**Expected:** a path such as `outputs/diagnosis-<UTC time>-<ID>` and a concise explanation of detected issues. The bundle includes:

- A structured status snapshot and selected cluster/workload metadata.
- Namespace events and bounded current/previous HSM logs.
- CPU/memory usage when the metrics API exists.
- The tail of the owned website supervisor and port-forward logs.

The command is read-only. It does not delete resources, restart services, reset PINs, clear faults, or run qualification. It does not copy token files, bootstrap credentials, Secrets, kubeconfig, or raw environment. Bundle directories/files use private permissions. Common secret markers are redacted from log text; inspect logs before sharing them outside the lab.

## Watch service logs

```sh
./scripts/logs-local.sh --tail 100
./scripts/logs-local.sh --follow
./scripts/logs-local.sh --previous
./scripts/logs-local.sh --container client --tail 50
```

`--previous` reads the prior container instance when Kubernetes retains it. No previous instance is a useful diagnostic result, not proof that collection succeeded. `--follow` streams until Ctrl-C. These commands use the saved context and `hsm-lab` namespace.

## Inspect events and resource pressure

```sh
make events
make resources
```

Events help identify image loading, scheduling, probes, and volume attachment failures. Resources shows configured requests/limits and actual CPU/memory usage. If metrics-server is unavailable, it reports that limitation; it does not install monitoring infrastructure or treat missing usage as zero.

## Read audit evidence

```sh
make audit
```

The helper runs the existing CLI inside the HSM container using its private bootstrap credential file. It prints audit metadata, not the credential. Current application reads themselves are audited. The latest 250 records do not constitute an external immutable audit archive; use the [audit investigation procedure](operations.html#audit-investigation) for uncertain mutations.

## Monitor a bounded window

```sh
./scripts/monitor-local.sh --interval 5 --count 12
```

This samples availability for roughly one minute. Omit `--count` to keep observing until Ctrl-C. It is an operator CLI, not a scheduled notification service. Monitoring and diagnosis do not alter failure exercises; investigate a degraded result before choosing a recovery action.

## Diagnose without erasing evidence

If Docker is unavailable, start it. If the original cluster is missing, preserve and investigate its storage before recreating anything. If the PVC is not Bound or `tokens.previous` remains after interrupted recovery, use the storage/recovery runbooks. An unavailable website never authorizes deleting its namespace, claim, or keys.

## Algorithm discovery and usage evidence

`make probe` reads live mechanisms, visible key types and usage across retained audit history. `./scripts/probe-local.sh --json` produces a named report for automation. See [Algorithm probe](probe.html) for authenticated inventory, query exclusion and failure behavior.

## Credential lifecycle

Management access now supports private saving, staged rotation, expiry and recovery. See [guided onboarding](onboarding.html), [credential lifecycle](credentials.html) and [management recovery](credential-recovery.html). Select an individual private file with `./scripts/labctl configure --credential-file FILE` for persistent lifecycle status, audit and probe access; `HSM_CREDENTIAL_FILE` provides an explicit override. The standalone external client accepts the same file through `--credential-file`. Token PINs and age backup identities remain separate.

## Persist the management credential selection

After saving or rotating an individual credential, run:

```sh
./scripts/labctl configure --credential-file /private/path/current-admin.key
make status
```

The checkout’s private `.lab/management-profile.json` holds a context-bound reference, not the credential. Lifecycle status, audit, probes, monitoring and diagnosis reuse it across terminal sessions and reboots; explicit `HSM_CREDENTIAL_FILE` takes precedence. Configured credential errors fail visibly, without bootstrap fallback. Run `make start` to establish the website connection after reboot, and reconfigure the path after rotation or recovery.

## Scoped runtime resources

`GET /api/v1/runtime` reports safe process/cgroup counters, sessions, pending opens and policy readiness. It requires read permission and P1 membership where enabled; no command lines, environment or secret values are returned. Use `hsmctl request GET /api/v1/runtime` with an explicit private credential file. See [load/failure qualification](p1-load-qualification.html#runtime-telemetry) for interpretation and metric coverage.

## Continuous audit custody

Use [continuous audit retention](audit-retention.html) for the read-only collector, private credential setup, start/stop/status commands, bounded journal API, health/metrics alerts and recovery from retained event bodies. Copying is asynchronous and a missing tail still blocks strict recovery. The local rehearsal models separate ownership; the working lab remains in local audit mode until explicit adoption.

In the opt-in witnessed stateful profile, read [LMS/XMSS budgets](stateful-signatures.html#operator-exhaustion-retirement-and-rotation) through the management API or console. Warning and critical states use remaining **permitted** signatures, including uncertain reservations. An unavailable original witness makes the report fail; do not treat a stale cached count as capacity. These are console notices, not scheduled desktop alerts.


## Dependency supervision and activation preflight

Use [startup supervision and preflight](supervision-preflight.html) for stage-specific readiness, pinned witness/collector profiles, image checks before maintenance, owned-child recovery and opt-in boot templates. The default local lab is unchanged; configuring supervision does not enroll a store. Metadata reads can advance audit observations, but the preflight changes no keys, PINs, roles, policy or workload state.


## Operational health and owner acceptance

Use [operational acceptance and alerts](operational-acceptance.html) for read-only health, sanitized/deduplicated notification attempts, private non-installing startup/health drafts and synthetic network-enforcement qualification. Actual desktop display, host-job registration, login/reboot and off-device custody remain explicit owner gates. The working source stays in local audit mode and the collector stays off until separately accepted enrollment.


The [authorized macOS acceptance](operational-acceptance.html#authorized-macos-startup-job-acceptance) now records a temporary synthetic startup job running and being removed, with the working source preserved, plus owner-confirmed interactive desktop delivery. Generated drafts pin their selected port. Permanent job installation, actual login/reboot, unattended delivery and off-device custody remain separate gates.
