Blurb: Bring the lab back after reboot, stop it without deleting keys, and tell a missing website connection from a failed HSM.

## Start after a laptop restart

Start Docker Desktop first, then run this from the project folder:

```sh
make start
```

**Expected:** the command prints the console and guide URLs and confirms that the supervised connection is running. The existing HSM workload resumes, and its persistent volume stays attached. Repeating start retains the same supervisor instead of launching another listener.

The start command uses `.lab/kube-context`, not whichever context happens to be active in kubectl. For a saved kind cluster, it can resume that cluster's existing stopped node containers. The recovered working lab also loads its private kubeconfig and [retained store profile](retained-recovery.html); startup refuses a changed PVC UID, host bind, marker, PV path or deployment guard. It never creates a replacement cluster, initializes a token, rebuilds an image, or resets an exercise.

## Keep the website available

The detached supervisor runs independently of the terminal. It exposes only `127.0.0.1:8084`, restarts its own port-forward child after an unexpected exit, and reconnects when the selected pod changes. Its operational logs are `.lab/supervisor.log` and `.lab/port-forward.log`.

Fresh installations do not install a login or boot service automatically. The recovered working lab has reviewed `org.hsm-lab.start` and `org.hsm-lab.health` launch jobs pointed at its dedicated cluster, plus a daily retained-backup job. After reboot, use `make status`; run `make start` if Docker Desktop or the job was unavailable at login. `make serve` uses the managed start path for a retained store. For an ordinary non-retained installation, it remains a foreground connection. Stop an unmanaged foreground connection before using managed start on the same port.

## Stop safely

```sh
make stop
```

**Expected:** the owned supervisor stops and the `hsm-lab` deployment scales to zero. The PVC stays Bound. Keys, token PIN state, management identities, policy, and audit remain on the same volume. Docker, the Kubernetes cluster, and other workloads keep running.

To stop only the website connection:

```sh
./scripts/stop-local.sh --website-only
```

PID metadata alone is not permission to kill a process. Stop verifies the expected script and unique owner marker before signaling a supervisor; stale state after a reboot cannot authorize killing an unrelated recycled PID.

## Read status

```sh
make status
./scripts/status-local.sh --json
```

| State | Meaning | Next action |
|---|---|---|
| `ready` | Cluster, workload, storage, website, and application status are available | Open the console |
| `website-offline` | Workload is healthy but its laptop-side connection is absent | Run start |
| `stopped` | Deployment is intentionally scaled to zero | Run start |
| `degraded` | An exercise, maintenance, application-status issue, storage problem, or stale backup is present | Diagnose; do not reset automatically |
| `unavailable` | A dependency or deployment is unavailable | Check Docker, cluster, and events |
| `context-mismatch` | Managed supervisor targets another context | Stop that instance explicitly before changing targets |

Status exits zero only for `ready`; other states return a nonzero exit code suitable for scripts. This checks availability, not cryptographic or hardware qualification.

For the retained working lab, `retained_store_guard: true` and `backup.recent: true` are part of ready status. The [retained recovery guide](retained-recovery.html) explains the host directory, 36-hour backup freshness limit and safe response to a missing cluster. Never use `make deploy` to repair a missing PVC.

## Choose another local port or context explicitly

```sh
./scripts/start-local.sh --port 8086
./scripts/status-local.sh --port 8086
```

The selected port is retained in the local controller state. Startup refuses an occupied unmanaged port rather than terminating another service. Stop the managed instance before changing ports or contexts. `--context` and `HSM_KUBE_CONTEXT` explicitly select another target; automatic startup accepts only existing local `kind-*` or `docker-desktop` contexts.

## Validate lifecycle behavior

```sh
python3 -m unittest discover -s tests -p 'test_labctl.py'
python3 tests/lifecycle_smoke.py
```

The smoke test briefly stops this lab, restarts it in a finally block, and checks the same PVC and token identities. It also terminates only the verified owned port-forward child to prove reconnection. Run it when temporary downtime is acceptable.

## Probe the resumed lab

After `make start` and `make status`, run `make probe` to inspect live mechanisms and retained algorithm evidence. The script uses the saved context and in-cluster API, so it works even when only the laptop-side website connection is unavailable. See [Algorithm probe](probe.html).

## Credential lifecycle

Management access now supports private saving, staged rotation, expiry and recovery. See [guided onboarding](onboarding.html), [credential lifecycle](credentials.html) and [management recovery](credential-recovery.html). Select an individual private file with `./scripts/labctl configure --credential-file FILE` for persistent lifecycle status, audit and probe access; `HSM_CREDENTIAL_FILE` provides an explicit override. The standalone external client accepts the same file through `--credential-file`. Token PINs and age backup identities remain separate.

## Persist the management credential selection

After saving or rotating an individual credential, run:

```sh
./scripts/labctl configure --credential-file /private/path/current-admin.key
make status
```

The checkout’s private `.lab/management-profile.json` holds a context-bound reference, not the credential. Lifecycle status, audit, probes, monitoring and diagnosis reuse it across terminal sessions and reboots; explicit `HSM_CREDENTIAL_FILE` takes precedence. Configured credential errors fail visibly, without bootstrap fallback. Run `make start` to establish the website connection after reboot, and reconfigure the path after rotation or recovery.


## Dependency supervision and activation preflight

Use [startup supervision and preflight](supervision-preflight.html) for stage-specific readiness, pinned witness/collector profiles, image checks before maintenance, owned-child recovery and opt-in boot templates. The default local lab is unchanged; configuring supervision does not enroll a store. Metadata reads can advance audit observations, but the preflight changes no keys, PINs, roles, policy or workload state.
