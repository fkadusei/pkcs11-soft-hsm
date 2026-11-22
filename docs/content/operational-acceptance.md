Blurb: Verify operational health and network isolation without enrolling the working store; prepare explicit startup and notification handoffs.

<span class="status implemented">AUTOMATED CHECKS IMPLEMENTED · OWNER HANDOFFS REMAIN</span>

## Current boundary

The working HSM remains in **local audit mode**, with existing keys/PINs and human access preserved. Its reserved witness remains at signed genesis, the collector is staged but off, and its draft activation profile is not selected for startup. These checks do not authorize live enrollment. Off-device custody remains unconfirmed.

The automated slice adds sanitized health observations, explicit notification attempts, private startup/health drafts and synthetic TCP/DNS policy checks. A backend accepting a notification does not prove that a person received it. A rendered plist or a successful `boot` command does not prove an actual login or laptop reboot. Permanent installation and actual login/reboot acceptance remain separate owner actions. The subsequent authorized temporary-job test and interactive desktop-delivery acceptance are recorded below.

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

<span id="desktop-delivery-owner-confirmation-pending"></span>

## Desktop delivery and owner confirmation

For a future delivery check when available at the laptop, submit a harmless fixed test message:

```sh
./scripts/labctl health --test-notification --notify \
  --notification-backend desktop --json
```

The banner appears at the top-right of the macOS desktop, outside the HSM webpage. If it is missed, click the menu-bar date/time to open Notification Center and look for “HSM Lab health”; it may be grouped under Script Editor.

This command does not read or mutate the lab. On macOS it submits a fixed message through the OS notification backend. `accepted: true` means the backend command succeeded; Focus mode, notification permissions or the absence of a visible user session may still prevent display. `human_delivery_confirmed` remains false. The owner must independently confirm seeing the message and record that acceptance before notification delivery is marked verified. The [desktop notification receipt](assets/desktop-notification-qualification.json) now records explicit owner confirmation and a matching screenshot for the second interactive test. The first submission was not seen. No notification setting was changed. This proves that interactive observation, not unattended delivery after a future login/reboot. Other platforms return a failed desktop attempt; stdout remains available.

## Prepare startup and monitoring drafts

Use new owner-only output directories outside `~/Library/LaunchAgents`. Set `START_DRAFT_DIR` and `HEALTH_DRAFT_DIR` to different private directories, then:

```sh
python3 scripts/prepare_startup.py --context kind-agent-platform \
  --state-dir "$PWD/.lab" --action boot --port 8084 \
  --output "$START_DRAFT_DIR/startup.plist"
python3 scripts/prepare_startup.py --context kind-agent-platform \
  --state-dir "$PWD/.lab" --action health --port 8084 --label org.hsm-lab.health \
  --interval 60 --output "$HEALTH_DRAFT_DIR/health.plist"
```

The renderer requires owner-controlled lifecycle state, private output directories, explicit context/namespace/port and resolved Python/tool paths. Use the actual selected management port for custom layouts; generated boot and health arguments preserve it explicitly. It refuses existing outputs and a destination under LaunchAgents. Drafts and empty log files are mode `0600`; generation performs no `launchctl` call or service action. The ignored `.lab/operational-handoff.json` locates the current private drafts and pending acceptance fields without storing any secret value. Review them locally with `plutil -lint FILE` and your editor.

The startup draft is a one-shot `boot` action with `KeepAlive: false`; it must not override an intentional stop through a restart loop. The health draft runs only observational `health --notify --notification-backend desktop` checks, at a bounded interval. The initial draft-only qualification installed neither job; the later owner-authorized working installation is recorded below. Regenerate/review drafts after Python/tool paths, context or storage selections change.

Before registration, obtain explicit owner approval for the exact job and target. The owner explicitly authorized the subsequent temporary per-user job test against a disposable cluster. It passed with exact-job removal and source-state preservation, as recorded below. The owner subsequently authorized working-job installation and a server-only stop/start test, both recorded below. Actual macOS login/reboot and unattended delivery still require separate acceptance. No script reboots/logs out the laptop, launches Docker Desktop, resets a cluster or converts a local store to witnessed mode.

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

The optional `--launch-agent` flag is a separate explicitly authorized macOS test requiring the private kubeconfig. It registers a uniquely named temporary user job against that synthetic cluster and must unload only that exact job. The later authorized macOS run executed this path successfully and verified job removal. The baseline 21-group/CI runs do not execute it. Temporary job execution does not establish actual logout/reboot acceptance.

## Acceptance evidence and owner handoff

The [local ARM64 operational receipt](assets/operational-acceptance.json) records **21 passing groups**, selected source/image fingerprints, fixture namespace/private-cluster cleanup and original-context continuity. The [cross-node network receipt](assets/working-network-qualification.json) records three acceptance groups and ten denied-flow entries, each measured twice, against the existing cluster plugin. Source and witness fixtures ran on different workers. The [working read-only receipt](assets/working-operations-qualification.json) records healthy staged observation, actual policy metadata matching that measured shape and private uninstalled/linted drafts. These are local pre-commit receipts with selected source fingerprints, not evidence of a new cryptographic backend or an independent administrator. CI repeats the automated slice on AMD64; its single-node network placement is reported separately. Host tests cover privacy, spoofed/stale health, concurrent deduplication, rejected delivery retries, backend separation, private-state safety and non-installing draft preparation. The owner handoff remains explicit: retain the accepted working-job installation/server-only restart evidence, defer actual macOS login/reboot until authorized, check unattended delivery, and arrange separate off-device archive/recovery-key/witness custody, then review the final enrollment window. Temporary job execution/removal and one interactive notification have now been accepted; the remaining gates stay open. None of these pending gates is marked complete by automation. The working lab stays local, with collection off and keys/PINs preserved.


## Positive-control readiness correction

The [first CI network receipt](assets/network-ci-baseline-failure.json) stopped at its initial DNS/TCP positive control before creating policies or measuring any denied flow. It records cleanup and does not establish an enforcement verdict. The original harness sampled that control once.

The revised harness waits within a bounded readiness budget, uses explicit IPv4/absolute DNS with bounded resolver attempts, reads a complete TCP marker across fragmented responses and records error phase/type/errno without raw exception text. The refreshed [cross-node receipt](assets/working-network-qualification.json) passed after its initial control required two attempts. A new [single-node private-cluster receipt](assets/single-node-network-qualification.json) also passed all three groups and twenty forbidden connection attempts, with namespace/cluster cleanup and original-context preservation. All denied-flow assertions remain strict. CI runs this gate earlier so fixture-readiness problems are detected before the long runtime suites. Host tests now total **103**.


## Authorized macOS startup-job acceptance

The [authorized macOS receipt](assets/launch-agent-qualification.json) records **22 passing groups**. A uniquely named per-user job ran `boot` against a new cluster/private kubeconfig and fresh synthetic HSM/witness storage. It restored only that fixture's dependencies, retained its existing synthetic key/PIN operation, completed the one-shot job with exit code 0, and verified the owned website/supervisor/collector were still healthy afterward before explicitly unloading the job. A post-removal query confirmed that exact label was absent. The fixture namespace, cluster and temporary access were removed. The original default context and working source PVC, token inventory, identities, policy, faults, partition settings and token-PIN reminder basis matched the pre-test observations; working mode stayed local.

The [first attempt](assets/launch-agent-first-port-failure.json) exposed a missing port argument: the generated job tried the default website port and safely refused an unmanaged occupied listener before scaling any workload. The renderer now pins `--port` explicitly for both boot and health drafts, with range validation and custom-port regression tests. The qualifier also stops early on a nonzero job exit, records bounded redacted diagnostics and verifies exact-label removal in cleanup.

An [intermediate attempt](assets/launch-agent-second-failure.json) exited nonzero with only a generic startup category; its detailed cause was not retained by the earlier harness. It was unloaded and its cluster cleaned with the source preserved. The final run passed after diagnostic capture was improved, without a further startup behavior change beyond the explicit-port fix. These are bounded observations; they do not prove unconditional startup reliability. Retain both failed receipts and perform intended-environment login/reboot acceptance before promotion.

The independent [desktop receipt](assets/desktop-notification-qualification.json) records OS acceptance, an initial unseen message and a second message the owner confirmed with a matching screenshot. No alert style, Focus, sharing or other notification setting was changed. The qualifier's own `desktop_delivery_confirmed: false` refers to its stdout-only synthetic check; the separate owner-confirmed interactive test has a distinct scope.

At this temporary-job milestone, permanent working jobs were uninstalled; the later installation/server-only acceptance below supersedes that status. Actual macOS logout/reboot, unattended desktop delivery and off-device custody remain open. No live enrollment, working PIN/key rotation or scanner activation occurred. The host suite now has **105 passing tests**.


## Working installation and server-only acceptance

The owner-authorized [installation receipt](assets/working-agent-installation.json) records the private per-user `org.hsm-lab.start` and `org.hsm-lab.health` jobs installed and loaded on November 21, 2026. The one-shot startup exited zero; two scheduled health runs passed. The [server-only restart receipt](assets/server-restart-qualification.json) records graceful stop/start of **only the HSM deployment** through the installed startup job, a new server pod on the original PVC, scheduled health after restart, and the same protected RSA key/existing PIN operating before and after. Source authority, policy, partition settings and PIN-reminder basis were preserved in local audit mode.

The laptop, Docker and Kubernetes nodes were not rebooted. Actual macOS login/reboot and unattended visual notification delivery remain unverified. The witness/collector activation profile is still unselected and collection remains off. Use [two-drive custody preparation](offdevice-custody.html) for the next recovery handoff; preparation is not off-device acceptance or live enrollment.
