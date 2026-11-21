Blurb: Verify operational health and network isolation without enrolling the working store; prepare explicit startup and notification handoffs.

<span class="status implemented">AUTOMATED CHECKS IMPLEMENTED · OWNER HANDOFFS REMAIN</span>

## Current boundary

The working HSM remains in **local audit mode**, with existing keys/PINs and human access preserved. Its reserved witness remains at signed genesis, the collector is staged but off, and its draft activation profile is not selected for startup. These checks do not authorize live enrollment. Off-device custody remains unconfirmed.

The automated slice adds sanitized health observations, explicit notification attempts, private startup/health drafts and synthetic TCP/DNS policy checks. A backend accepting a notification does not prove that a person received it. A rendered plist or a successful `boot` command does not prove an actual login or laptop reboot. Installation, human delivery and actual login/reboot acceptance remain separate owner actions.

## Observe health without changing the lab

```sh
./scripts/labctl health --context kind-agent-platform --json
```

Expected for a healthy local lab: `ready: true`, `source_audit_profile: local`, `collector_expected: false`, empty `alerts`/`events`, `lab_mutation_performed: false` and `human_delivery_confirmed: false`. There is no credential-bootstrap fallback. Authenticated metadata reads retain their ordinary audit records. The checker does not start services, reset faults, change credentials/PINs or select a dependency profile.

Inspect the staged witness explicitly without starting collection:

```sh
ACTIVATION_PROFILE="$(python3 -c 'import json; print(json.load(open(".lab/activation-staging.json"))["profile"])')"
./scripts/labctl health --context kind-agent-platform \
  --profile "$ACTIVATION_PROFILE" --json
```

Expected: fresh signed witness sequence **0**, local source mode and `collector_expected: false`. This is health for the current staged layout, not enrollment readiness. [Activation preflight](supervision-preflight.html) still rejects unconfirmed custody and future collector catch-up.

For an enrolled synthetic/accepted store, health additionally requires the original pinned witness, a live owned collector process, a live monitoring endpoint, fresh saved evidence and acceptable lag. A cached `ready: true`, a foreign process on the health port or a stopped collector's old record cannot establish readiness. Saved evidence freshness is checked independently of the HTTP listener, so a hung process can report both unavailability and stale evidence.

## Explicit alert attempts and recovery

```sh
./scripts/labctl health --context kind-agent-platform \
  --notify --notification-backend stdout --json
```

`stdout` returns structured events for an operator or separately managed local consumer. It does not establish that a downstream consumer received them. Healthy checks emit no routine event. Newly active categories emit once, accepted persistent categories repeat after one hour by default, and recovery emits once. Use `--repeat-seconds 3600` to select an interval from 60 through 86,400 seconds. A failed backend submission is retried rather than recorded as accepted.

Notification history is mode `0600` under the private `.lab/health-notifications/` subdirectory, locked and atomically persisted. It is scoped to the selected context, namespace, profile digest and backend. A dry `health` invocation does not create it. Preserve invalid history for inspection rather than deleting it to hide an alert. No process is killed and no policy is weakened in response to an alert.

| Category | Operator response |
| --- | --- |
| `docker_unavailable`, `cluster_unavailable`, `health_metadata_unavailable` | Restore metadata access; do not assume missing metadata proves the engine stopped |
| `source_unavailable`, `website_unavailable`, `supervisor_unavailable` | Inspect deployment and owned connections; preserve storage |
| `management_access` | Check the selected individual credential and expiry; no bootstrap fallback |
| `witness_unavailable`, `dependency_configuration` | Restore the original identity/configuration; never reset an enrolled stream |
| `collector_unavailable`, `collector_not_ready`, `stale_evidence`, `journal_lag` | Stop critical writers when required by the accepted custody contract; investigate process, access and catch-up |
| `source_authentication` | Restore the dedicated auditor through its credential lifecycle; never grant administrator/cryptographic access to the collector |
| `storage_pressure`, `storage_failure`, `capacity_exceeded` | Preserve custody, restore space/permissions and verify continuity |
| `integrity_error`, `clock_anomaly`, bounded transport/catch-up failures | Preserve evidence and investigate before resuming admission |

Messages contain fixed categories and the documentation URL, without token selectors, usernames, origins, private file paths, credential values or raw exceptions. The checker distinguishes control metadata failures from source-service failures. Scheduled health observation is not a new native admission barrier or a zero-loss retention guarantee.

## Desktop delivery — owner confirmation pending

When available at the laptop, submit a harmless fixed test message:

```sh
./scripts/labctl health --test-notification --notify \
  --notification-backend desktop --json
```

This command does not read or mutate the lab. On macOS it submits a fixed message through the OS notification backend. `accepted: true` means the backend command succeeded; Focus mode, notification permissions or the absence of a visible user session may still prevent display. `human_delivery_confirmed` remains false. The owner must independently confirm seeing the message and record that acceptance before notification delivery is marked verified. Desktop delivery was not confirmed while the owner was unavailable. Other platforms return a failed desktop attempt; stdout remains available.

## Prepare startup and monitoring drafts

Use new owner-only output directories outside `~/Library/LaunchAgents`. Set `START_DRAFT_DIR` and `HEALTH_DRAFT_DIR` to different private directories, then:

```sh
python3 scripts/prepare_startup.py --context kind-agent-platform \
  --state-dir "$PWD/.lab" --action boot \
  --output "$START_DRAFT_DIR/startup.plist"
python3 scripts/prepare_startup.py --context kind-agent-platform \
  --state-dir "$PWD/.lab" --action health --label org.hsm-lab.health \
  --interval 60 --output "$HEALTH_DRAFT_DIR/health.plist"
```

The renderer requires owner-controlled lifecycle state, private output directories, explicit context/namespace and resolved Python/tool paths. It refuses existing outputs and a destination under LaunchAgents. Drafts and empty log files are mode `0600`; generation performs no `launchctl` call or service action. The ignored `.lab/operational-handoff.json` locates the current private drafts and pending acceptance fields without storing any secret value. Review them locally with `plutil -lint FILE` and your editor.

The startup draft is a one-shot `boot` action with `KeepAlive: false`; it must not override an intentional stop through a restart loop. The health draft runs only observational `health --notify --notification-backend desktop` checks, at a bounded interval. Neither was installed or registered in the working login session. Regenerate/review drafts after Python/tool paths, context or storage selections change.

Before registration, obtain explicit owner approval for the exact job and target. A temporary per-user launch-job test would execute a host startup mechanism even when its HSM target is synthetic; it remains unperformed. Installing the working jobs, testing actual login/reboot, confirming notification display and verifying original source/witness PVCs afterward require separate acceptance. No script reboots/logs out the laptop, launches Docker Desktop, resets a cluster or converts a local store to witnessed mode.

## Measure network-policy enforcement

Kubernetes requires an enforcing network plugin; merely creating a NetworkPolicy is insufficient. See the [upstream NetworkPolicy contract](https://kubernetes.io/docs/concepts/services-networking/network-policies/).

```sh
python3 tests/qualify_network.py \
  --context "$HSM_CONTEXT" --confirm-context "$HSM_CONTEXT" \
  --image hsm-lab/client:local --output outputs/network-qualification.json
```

The qualifier requires matching explicit contexts and preloaded fixture images. It creates only fresh random restricted namespaces/pods, with no token volume, HSM credential, PIN, host network or service-account token. All intended and forbidden endpoints must first be reachable without policies, preventing dead endpoints from producing a false pass. Fixture DNS uses absolute IPv4 names and bounded resolver attempts. Positive controls wait up to 30 seconds for end-to-end readiness and assemble the complete bounded TCP marker. Receipts record retry counts and, on failure, sanitized resolve/connect/response phases. Forbidden connections still fail acceptance on any successful TCP connection. It then creates a synthetic copy of the source-deny/witness-allow/DNS policy shape.

After policies apply, the source must resolve and connect to the witness on TCP 8443. Repeated new connections must fail for the wrong witness port, unrelated source egress, an unauthorized namespace, a wrong source label and management ingress. Tests cover both Service and direct Pod addresses. When multiple schedulable nodes exist, source and witness must be on different nodes; placement and plugin images are recorded. A permitted forbidden flow returns failure and blocks acceptance; the qualifier never replaces the shared CNI or broadens a live policy to make the test pass.

Only exact namespaces created by that invocation are removed. The original kubeconfig context and working source resources remain untouched. The receipt establishes the measured IPv4 TCP/DNS fixture paths, configuration and plugin version; it does not establish host-administrator isolation, host-network/node traffic isolation, IPv6/UDP coverage, remote firewalls or universal enforcement in another deployment. Requalify after a network-plugin or policy change.

## Reproduce synthetic operational qualification

Create/load images and a new private-context cluster using the [existing rehearsal procedure](witnessed-audit.html#run-the-disposable-kubernetes-rehearsal), then:

```sh
KUBECONFIG="$AUDIT_PRIVATE/kubeconfig" python3 tests/qualify_audit.py \
  --context "kind-$AUDIT_CLUSTER" --operations \
  --hsm-image hsm-lab/server:audit --client-image hsm-lab/client:audit \
  --witness-image hsm-lab/witness:audit \
  --output outputs/operational-acceptance.json
```

This extends the 16-group supervision profile with live health, an actually paused collector, stale/unavailable deduplication and recovery, collector-credential rejection/restoration, actual witness outage/recovery and explicit submission-versus-human-delivery semantics. All keys/credentials are synthetic. The working reserved witness is never enrolled or reset. CI runs this profile without a GUI job or desktop notification and retains its own exact-commit receipt.

The optional `--launch-agent` flag is a separate explicitly authorized macOS test requiring the private kubeconfig. It registers a uniquely named temporary user job against that synthetic cluster and must unload only that exact job. This path was not executed in the recorded run. Its existence, dry rendering tests and a valid plist do not establish host-job or login/reboot acceptance.

## Acceptance evidence and owner handoff

The [local ARM64 operational receipt](assets/operational-acceptance.json) records **21 passing groups**, selected source/image fingerprints, fixture namespace/private-cluster cleanup and original-context continuity. The [cross-node network receipt](assets/working-network-qualification.json) records three acceptance groups and ten denied-flow entries, each measured twice, against the existing cluster plugin. Source and witness fixtures ran on different workers. The [working read-only receipt](assets/working-operations-qualification.json) records healthy staged observation, actual policy metadata matching that measured shape and private uninstalled/linted drafts. These are local pre-commit receipts with selected source fingerprints, not evidence of a new cryptographic backend or an independent administrator. CI repeats the automated slice on AMD64; its single-node network placement is reported separately. Host tests cover privacy, spoofed/stale health, concurrent deduplication, rejected delivery retries, backend separation, private-state safety and non-installing draft preparation. The owner handoff remains explicit: approve host-job registration if desired, confirm seeing a test desktop alert, perform the planned login/reboot, arrange separate off-device archive/recovery-key/witness custody, then review the final enrollment window. None of these pending gates is marked complete by automation. The working lab stays local, with collection off and keys/PINs preserved.


## Positive-control readiness correction

The [first CI network receipt](assets/network-ci-baseline-failure.json) stopped at its initial DNS/TCP positive control before creating policies or measuring any denied flow. It records cleanup and does not establish an enforcement verdict. The original harness sampled that control once.

The revised harness waits within a bounded readiness budget, uses explicit IPv4/absolute DNS with bounded resolver attempts, reads a complete TCP marker across fragmented responses and records error phase/type/errno without raw exception text. The refreshed [cross-node receipt](assets/working-network-qualification.json) passed after its initial control required two attempts. A new [single-node private-cluster receipt](assets/single-node-network-qualification.json) also passed all three groups and twenty forbidden connection attempts, with namespace/cluster cleanup and original-context preservation. All denied-flow assertions remain strict. CI runs this gate earlier so fixture-readiness problems are detected before the long runtime suites. Host tests now total **103**.
