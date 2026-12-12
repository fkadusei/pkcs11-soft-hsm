Blurb: Reproducible checks, actual outcomes, and the limitations that remain after a successful local run.

## Evidence sources

Run `make check` for generated gateway/documentation/API consistency, Go tests and vet, and the TypeScript production build. Run `make qualify` in the disposable Kubernetes lab for actual engine operations and recovery.

The runtime report is `outputs/qualification.json`. It records completed acceptance groups, engine, transport, architecture, and time. A failed run stops before writing a new successful report; inspect the failing output and the timestamp of any previous report.

## Current local qualification

**All 11 runtime acceptance groups passed on the local ARM64 Kubernetes deployment.** The [saved evidence receipt](assets/qualification.json) records the actual engine, transport, time, image identities, source checks, browser checks, and limits. Its machine timestamp is UTC; the qualification run was on October 4, 2026 in America/New_York.

The result includes token initialization, OpenSC, protected attributes, process isolation, all three RSA sizes, SHA-256/384 PKCS#1 and PSS profiles, P-256/P-384 ECDSA and independently checked ECDH, the engine's limited OAEP profile, SHA-256/384, HMAC, RNG, independently checked AES wrapping, GCM tag rejection, and revocation of a pending signing operation. Python, Go, Java, OpenSSL-verified CSR, envelope encryption, native C buffer/handle checks, persistent lockout, role restrictions, and recovered-key signing also passed.

Go race checks on both host and Linux exercised management roles, cookie-origin rejection, lockout persistence, unresolved audit, authenticated recovery, wrong identities, corruption, traversal, links, duplicate entries, and a closed-audit-database refusal. A real policy-socket outage blocked an existing client and recovered after the socket was restored. Go vet, TypeScript/Vite, and all 29 documentation pages' links, anchors, offline index, and generated consistency checks passed.

## Browser verification

Desktop and mobile documentation layouts, light/dark themes, search, keyboard navigation, mobile navigation, and scrollable reference tables were inspected. The actual console rejected an invalid credential and cleared its input. Authenticated auditor views displayed real service data without exposing mutation controls; a temporary loopback-only read adapter supplied that test identity, then its identity was revoked.

Operator/security mutations were tested through the real management API. This is distinct from claiming automated browser execution of every PIN-changing or destructive operator form. Qualification of physical protections, CNI enforcement, AMD64 runtime, and future quorum/replication remains outside this result.

## Release qualification groups

| Group | Required evidence |
|---|---|
| Gateway and ABI | Discovery buffers, invalid handles, policy table, OpenSC, client mount isolation |
| Classical cryptography | Independent positive/negative checks for documented profiles |
| Language clients and PKI | Python, Go, Java, and independently verified certificate request |
| Operator controls | Multiple tokens, role separation, persistent retry limit and SO recovery |
| Failures | Blocked cryptographic operations under outages, session caps, measured latency, reset |
| Recovery | Encrypted backup, corruption rejection without replacement, recovered identity/attributes and signing |
| Documentation/console | Links, anchors, search, themes, responsive layouts, and usable operator flows |

A group is **tested** only when it appears in the saved successful report or a separately recorded verification artifact. The feature matrix's “implemented” label alone does not meet this gate.

## Scope of the result

Local qualification establishes the tested software behavior. It does not establish hardware tamper resistance, host-admin isolation, external audit immutability, certified operation, CNI NetworkPolicy enforcement, AMD64 runtime qualification, quorum or clustering. See [PQC verification](pqc-verification.html) for separate algorithm evidence.

## Repeating checks

Retain the exact output and image IDs after a successful run. Repeat relevant checks when code, policy, engine, transport, storage, or client bindings change. Investigate failures before widening or repeating unrelated tests.

## PQC engine regression

The pinned PQC engine and transport passed all 11 classical acceptance groups on Linux ARM64 in the isolated qualification namespace. This includes OpenSC, Python, Go and Java signing, independently verified RSA/EC results, AES-GCM rejection, wrapping, PIN lockout, policy enforcement, encrypted recovery and native ABI checks. See [PQC verification](pqc-verification.html) for the four additional groups and remaining profiles. The older classical evidence above is retained as historical evidence; current PQC and regression runs appear separately in the register.

## Algorithm probe qualification

The live probe checks passed on Linux ARM64 in a disposable namespace: named classical/PQC discovery, public versus authenticated inventory, key sizes/curves/parameter sets, real signing/KEM execution versus length queries, aggregation beyond 250 records, policy filtering, auditor read/denial and outage errors. All 11 classical and four PQC acceptance groups passed after the audit/inventory changes.

Browser checks passed for names, token filtering, authenticated metadata, PIN clearing, JSON download, no-login scope on refresh, explicit stale-snapshot errors, 390-pixel layout and persistent themes. The scoped browser adapter forwarded only probe reads for disposable test keys. Source checks cover additive migration, historical ambiguity, unknown identifiers and stdin-only PIN handling. The [probe guide](probe.html) documents boundaries and commands; the [evidence register](assets/qualification.json) records the run metadata.

## Standalone external client qualification

The independent client was built from a copy of only its own Go module outside the repository, with CGO disabled and standard-library-only dependencies. On Darwin ARM64 it consumed the working Linux HSM lab through the authenticated loopback HTTP API, matched direct API capability IDs, reported all four named PQC mechanisms, preserved public scope and retained usage evidence, rejected an invalid management credential with HTTP 401, and read the existing RSA proof token’s private metadata using existing credential/PIN files. Six live checks passed; no identities, keys or policy changes were created.

Client tests cover verified TLS/custom CA trust, remote HTTP and secret URL rejection, no redirects/retries, bounded/single JSON responses, required scopes/version/count consistency, private input/output permissions, overwrite refusal, error-body suppression, unknown-field exclusion, terminal-control stripping and reflected-authentication-input rejection. See [the external-client guide](external-probe.html) and [evidence register](assets/qualification.json). Client-side trust verifies transport and report structure; it does not independently prove the server’s audit integrity. Remote HTTPS deployment and untested platform runtimes require their own qualification.

## Credential lifecycle qualification

[Credential verification](credential-verification.html) records the current milestone: private saving before activation, explicit expiry, rotation, stale-cookie rejection, role-preserving recovery, bootstrap retirement in isolated storage and stopped-service recovery with protected-key/PVC continuity. Nine working-lab checks passed with a disposable auditor, while the original administrator, token PINs and key inventory remained intact. Classical, PQC, probe and external-client regressions passed; see the separate credential entry in the [evidence register](assets/qualification.json).

## Join an existing lab

The [joining guide](join-existing-lab.html) has marked command blocks exercised by `tests/qualify_join.py`. The verifier uses disposable storage and identities, simulates a private local handoff, checks role/expiry/session behavior, and runs public discovery and independently verified signing. It leaves working-lab identities, token PINs and keys untouched. Network access approvals and real secret-delivery systems are operator prerequisites, not features proven by this local test.

```sh
make cli external-probe
python3 tests/qualify_join.py --context "$(cat .lab/kube-context)"
```

Eight joining checks passed on the local Kubernetes platform. Both operator and auditor handoffs were rotated, their original credentials rejected, their console-session API logins accepted, and their final access revoked with session rejection. The operator signed and independently verified twice, rejected modified messages and a mismatched token selector, and left no session keys or PIN files. Browser checks passed for the new navigation entry, command search, exact rendered signing text and a 390px layout. The namespace and temporary identities were removed; the working lab was not modified by qualification.

## Rotation reminders

[Reminder verification](reminders.html#api-and-verification) covers personal metadata, date boundaries, real managed PIN changes, credential generation changes, per-user ownership, role denials, audit secrecy, private cached snapshots and duplicate suppression. OS delivery depends on a configured desktop scheduler and notification permissions; an emitted metadata alert is not an OS delivery receipt.

Seven reminder workflow checks passed in disposable storage, alongside all 11 classical, four PQC and nine probe groups. Browser checks exercised saved preferences, due cards, an overview warning banner, and a 390px layout with no PIN-value input. Desktop notification scheduling is optional and visible OS delivery remains subject to app/OS permission settings.

## Planning and future release gates

The sections below record completed P1 partition/membership and P2 sign-only experiments, full recovery and bounded load/failure evidence. Production promotion, working-store migration and the remaining P3–P7 controls have separate acceptance gates in the [roadmap](roadmap.html#proposed-milestone-sequence). Historical receipts retain their source, image, environment and date scope. Documentation validation checks generated pages, search, links and anchors. Every new lab command must also be executed against disposable state. The [FIPS assessment](fips-readiness.html) includes bounded provider and native EC implementation evidence with an unvalidated current status.

## P1 partition prototype

The opt-in [P1 prototype](partitions.html) is qualified separately from the working lab. Reproduce it with `python3 tests/qualify_partitions.py --context YOUR_CONTEXT --crypto-regression`. The suite creates private disposable storage and records results in `outputs/partition-qualification.json`; it never mounts the working PVC or uses its credentials. The classical/PQC harness explicitly re-admits after maintenance, while separate negative tests require denial until readmission. See the page for tested boundaries and outstanding production gates. Historical receipts retain their original scope.

Local ARM64 result, 2026-10-25: **ten partition groups, 11 classical groups and four PQC groups passed** in disposable `hsm-p1-qualification-*` storage. The receipt in the evidence register describes the candidate source base; green CI is a separate commit-specific gate. No working-lab credentials or PVC were mounted. Linux policy-wire tests additionally check loss of authority after intent/delay and after an engine-result message, without claiming simulated messages are cryptographic executions.

## Complete platform recovery

Local disposable legacy and P1 rehearsals passed **15 acceptance groups**, including six representative key profiles, source PVC/access preservation, whole-state recovery, archived-access rejection, persistent PIN lockout, reminders/progress/audit, partition UID/readmission and corruption/existing-target rejection. Run `python3 tests/qualify_platform_recovery.py --context YOUR_CONTEXT` after building/loading images. Results are in `outputs/platform-recovery-qualification.json`; CI uploads its own receipt for the published commit. See [the operator/developer runbook](platform-recovery.html) for scope, prerequisites, exact commands and limits. Recovery into fresh storage is distinct from live rollback or production cutover.

A separate working-lab rehearsal also passed: the encrypted full backup was restored into a new PVC, all ten initialized tokens were present, the original management credential was rejected there, and the existing protected RSA key signed and verified independently in both source and recovery. The original PVC, policy and administrator credential metadata were preserved. The rehearsal namespace and its temporary credential were removed; the private encrypted backup, recovery identity and receipts remain outside the checkout. Off-device custody is not configured by this verification.

## Partition membership and console

Seven dedicated [membership acceptance groups](partition-membership.html#qualification-and-cleanup) passed in disposable P1 storage. Classical/PQC partition and full-recovery regressions also passed with explicit synthetic memberships. Browser verification covers administrator controls, auditor metadata without mutation forms, labelled inputs and mobile layout. Immutable custody and username-incarnation checks are unit-tested; no authenticated remote-native or global-directory claim is made. Reproduce with `python3 tests/qualify_membership.py --context YOUR_CONTEXT`.

## P1 load and failure qualification

The [declared laboratory profile](p1-load-qualification.html) covers 12 workload cohorts and 14 failure/cleanup groups. The [standalone report](assets/p1-load-report.html) and [JSON receipt](assets/p1-load-report.json) preserve local measurements, resource limits and source/image identities. CI runs the same complete profile and uploads a separate receipt. Partial diagnostics never count as qualification. Initial failed cleanup evidence is retained as historical observations; no performance improvement is inferred from before/after timings.


## P2 qualification

Run `python3 tests/qualify_keys.py --context kind-agent-platform` against current images. The disposable profile records `outputs/p2-qualification.json` and exercises trusted identity, independent RSA/ML-DSA signing, native bypass denials, expiry/sharing, retirement, restart, audit and complete cold recovery. CI runs the same profile. This suite provides bounded functional evidence. The separate P2 load/failure suite below adds its declared concurrent-client evidence. Production promotion and sustained intended-environment capacity remain open. See [P2 scope](key-permissions.html).

The recorded [local P2 functional report](assets/p2-qualification.json) contains nine passing groups, scoped source digests and browser checks. CI independently reruns the profile and uploads its result for the tested commit.


## P2 load and failure qualification

Run `python3 tests/qualify_key_load.py --context YOUR_CONTEXT` for the complete [P2 laboratory profile](p2-load-qualification.html). It requires six complete measured cohorts, all permission/failure barriers, independent signature verification, runtime coverage and bounded cleanup. The local [HTML report](assets/p2-load-report.html) and [JSON receipt](assets/p2-load-report.json) record source/image identities; CI runs the same profile separately.


## FIPS provider-foundation qualification

The [provider-foundation guide](fips-readiness.html#foundation-evidence-and-blockers) and [local receipt](assets/fips-foundation.json) record twelve passing synthetic provider/admission checks with successful namespace cleanup. The evidence includes positive primitive workflows, verification outside the candidate provider, missing/corrupted provider rejection, simulated self-test failure and early server/worker/archive/recovery profile rejection. A legacy ECDSA bypass was reproduced and ECDH legacy imports were observed. Overall HSM Level 1 readiness remains BLOCKED and validation status remains unvalidated. CI runs `python3 scripts/qualify_fips.py --context kind-hsm-ci` with its own candidate image and receipt.


## Native EC provider qualification

The [v2 guide and receipt](fips-ec-provider.html) add thirteen top-level acceptance checks and two P-256/P-384 matrices. Successful operations are attributed to the expected provider. Five test-only operation failures per curve must reject, and signing must recover after reset. A checksum-pinned pre-port engine creates persistent keys, then the patched engine signs and derives with the same public-key identities. The historical v1 receipt remains frozen. CI independently repeats v2 on AMD64 and uploads its source-bound receipt. Passing this experiment leaves HSM Level 1 readiness BLOCKED and validation unvalidated.


## P3 witnessed-audit qualification

The [audit guide](witnessed-audit.html) and [local receipt](assets/audit-qualification.json) record ten passing fresh-store Kubernetes groups with namespace cleanup. The suite runs a separate TLS witness store, actual protected RSA signing, private export, independent fresh-head verification with retained observer anchors, tampered/truncated export rejection, observer roles, restart, outage denial/cleanup and offline management recovery with key continuity. Go tests cover journal/projection changes, omission, rollback, nonce/pin/TLS failures, acknowledgement uncertainty and export concurrency. Linux policy tests separately verify native result withholding. CI repeats the runtime suite on AMD64 with its own artifact. Local ownership separation is simulated, and the current working lab remains on local audit mode.

## P3 existing-store enrollment and full recovery

The [adoption/recovery guide](audit-adoption.html) and [ARM64 receipt](assets/audit-adoption-qualification.json) record fourteen passing disposable Kubernetes groups. They retain pre-enrollment management history, protected-key continuity, independently labelled historical baselines, the original outage/restart/observer contracts, complete-journal encrypted recovery, old-credential rejection and older-store fencing. Namespace and private cluster cleanup passed without changing the working lab or its Kubernetes context. CI executes this suite separately from the original fresh-store suite.

Go race tests cover preserved authority/policy/lockouts/reminders, stale plans, lost acknowledgements, pending resumption, missing/stale/modified journals, re-encrypted archive substitution and post-intent plan changes. These are bounded unpartitioned-store results. Local ownership is simulated. Continuous journal retention is covered by the separate collector slice below. Combined P1/P2 recovery, witness key rotation, independent remote acceptance and production resource budgets remain open. The default working lab stays on local audit until explicit adoption.


## Continuous audit-retention qualification

The [collector guide](audit-retention.html) defines the separate continuous-retention suite, bounded unit/race cases, start/stop/status/metrics and loss-recovery procedure. The [local ARM64 receipt](assets/audit-retention-qualification.json) records **20 passing groups** with namespace and private-cluster cleanup. It checks native signing during collection, credential/storage/witness failures, stale monitoring, restart, retained post-backup history, source-journal loss, strict platform recovery, old-access rejection and protected-key continuity. Selected source fingerprints, image identities and the host collector binary hash are retained. CI runs a separate AMD64 receipt. Local ownership is simulated; asynchronous copying has a nonzero loss window. Independent remote custody, synchronous retention and larger catch-up/archival workloads remain separate gates. The [P2 recovery profile](p2-witness-recovery.html) has its own bounded local test.


## Secure scanner qualification

The [scanner guide](secure-scanner.html) defines the dedicated mTLS read profile and its disposable Kubernetes evidence. Tests cover staged private activation, certificate binding, narrow scopes, limits, expiry/rotation/revocation, management separation, real native public discovery, audit privacy and witness-outage rejection. Go race tests additionally check in-flight revocation, completion-acknowledgement loss and encrypted cold recovery without reviving machine access. The [local ARM64 receipt](assets/scanner-qualification.json) records **19 passing groups**, selected source/image fingerprints, namespace cleanup and original-context continuity. It includes a separately deployed network client with no HSM data/gateway mounts and the standalone Go probe. Earlier failed fixture receipts remain under `outputs/`. CI repeats the same slice on AMD64. Full HTTPS management/console, independent remote deployment and production resource budgets remain separate gates.


## Working-lab activation preparation

The [activation plan](activation-plan.html) and [sanitized receipt](assets/activation-preparation.json) record ten passing working-store preparation checks: fresh age-encrypted snapshot, authenticated restoration of all ten initialized tokens to a separate PVC/private-context cluster, new recovery administrator login, old-access rejection, identical protected RSA public-key fingerprint and restrictive attributes, existing-PIN signing with independent verification, original PVC/authority/policy/PIN-reminder continuity and cleanup. Eleven token slots and three management identities remained in the source. Other private/secret keys were not individually exercised. The backup and separate age identity remain private outside the checkout; off-device custody and actual activation remain unresolved.


## Startup supervision and preflight

The [supervision guide](supervision-preflight.html) defines separate startup/enrollment/operation readiness, private profile binding, image checks and owned dependency recovery. The disposable runtime slice exercises witness-first startup, stopped-resource non-mutation, missing helper images, idempotency, actual collector/tunnel crashes, witness outages, safe stop/boot and preserved native-key operation. The [ARM64 receipt](assets/supervision-qualification.json) records **16 passing groups**, selected source/image fingerprints and private-cluster/namespace cleanup. CI repeats this suite on AMD64. Working-lab read-only startup and missing-image checks preserved current metadata/profile references and verified its existing protected RSA operation. No working supervision profile or OS boot agent was installed.


## Working-lab dependency staging and refreshed recovery

The [staging receipt](assets/activation-staging.json), [preflight observation](assets/activation-staging-preflight.json) and [refreshed recovery receipt](assets/activation-preparation-refresh.json) record the November 21 staging boundary on runtime `7ecf600`. Signed genesis/pin/TLS, actual source-to-witness DNS/TLS, finite auditor private activation/negative authorization, unmounted writer configuration and private draft references pass. Refreshed format-1 recovery authenticates all ten initialized token stores, restores them in isolated new storage, verifies fresh recovery login/old-access rejection and the same protected RSA fingerprint/attributes/existing PIN, then removes the rehearsal cluster/access. Four source identities include one added collector auditor; pre-existing identities and token/PIN state remain unchanged. No collector database, live enrollment, selected supervision profile, scanner listener or OS startup task is installed. Custody is unconfirmed; CNI deny enforcement, actual OS login/monitor delivery and other individual private-key operations remain unqualified. The [activation guide](activation-plan.html#recorded-dependency-staging-and-refreshed-recovery) states the next gates and forbids treating a live-witness restore as a parallel rehearsal.


## Operational health and network enforcement

The [operational acceptance guide](operational-acceptance.html) and [21-group ARM64 receipt](assets/operational-acceptance.json) add actual paused-collector stale health/dedup/recovery, collector access failure/recovery, witness-outage event recovery and explicit backend-versus-human delivery semantics to the 16-group supervision profile. Fixture namespace/private-cluster/context cleanup and selected source fingerprints pass. The [network receipt](assets/working-network-qualification.json) records ten forbidden IPv4 TCP paths, each retried twice, pre-policy reachability controls and preserved allowed DNS/TCP. Source/witness fixtures were on separate worker nodes; only fresh synthetic namespaces were changed and cleaned. The [working read-only receipt](assets/working-operations-qualification.json) confirms current policy metadata matches that measured shape, source stays local, collector stays off, and startup/health drafts are rendered/linted without installation. These local pre-commit receipts do not establish host/node/IPv6/general-network isolation. The later authorized macOS acceptance below covers temporary GUI-job execution/removal and owner-confirmed interactive desktop display. Permanent installation, actual logout/reboot, unattended delivery and off-device custody remain unverified. The host suite has 103 passing tests; CI repeats the operational and network qualifiers with exact-commit artifacts and reports its own topology.


The first operational-update CI run stopped at a [network positive-control setup failure](assets/network-ci-baseline-failure.json), before any policies or denied-flow measurements. The corrected bounded readiness/fragmented-response probe passed fresh cross-node and [single-node](assets/single-node-network-qualification.json) rehearsals; the cross-node control required a second setup attempt. Error diagnostics identify resolution, connection or response phases without raw exception text. The negative assertions were retained and the gate moved earlier in CI. Retain the failed receipt alongside passing evidence; it is not a failure of an observed deny assertion.


## Authorized temporary startup job and desktop display

The [macOS acceptance procedure](operational-acceptance.html#authorized-macos-startup-job-acceptance) and [22-group receipt](assets/launch-agent-qualification.json) record an explicitly authorized temporary per-user job restoring only disposable witnessed dependencies, verified synthetic-key/PIN operation, one-shot exit code 0, post-exit owned supervision/collector health, exact job unloading and namespace/private-cluster cleanup. Working source inventory/authority/policy/PIN-reminder basis and original context were preserved in local mode. The first run safely exposed the default-port mismatch; generated drafts now carry the selected `--port` for both boot/health, with custom/range tests. A generic intermediate job failure remains recorded without a classified detailed cause; the final run passed after bounded diagnostics were improved. The [separate desktop receipt](assets/desktop-notification-qualification.json) records owner acknowledgement and a matching screenshot of the second interactive message, with no notification settings changed. These local pre-commit receipts do not establish actual logout/reboot, unattended notification delivery, permanent installation, off-device custody or live enrollment. Host tests total 105.


## Local off-device custody preparation

The [two-drive custody guide](offdevice-custody.html) and [preparation receipt](assets/offdevice-custody-preparation.json) record five local preparation groups, fourteen payload files (about 316 MB), three authenticated age archives, consistent SQLite backup via a witness-PVC read-only helper and exact helper cleanup. The source remained local with original authority/policy/PIN-reminder basis, and source/witness workloads were not restarted. The existing recovery identity was consumed internally only for validation, never displayed or copied into the payload set. No off-device transfer or custody attestation occurred. The [synthetic age verifier receipt](assets/custody-verifier-qualification.json) records four positive/negative groups. Wrong-key, corrupt-ciphertext and independently anchored inventory replacement cases reject. Physical drive encryption/separation/unlock, PIN-record availability, actual copied-media verification and cold recovery remain owner gates. This format-1 kit is not a complete post-enrollment witnessed recovery set.


The later [working-job installation and server-only restart](operational-acceptance.html#working-installation-and-server-only-acceptance) receipts supersede earlier uninstalled-job status. They establish scheduled health and existing protected-key/PIN continuity after restarting only the HSM deployment; they do not establish a laptop reboot or unattended visual delivery. The current host suite has **111 passing tests**.


## Isolated witness-only cold recovery

[Witness recovery qualification](witness-recovery.html) adds bounded authenticated offline state preparation, exact original signing/checkpoint continuity and a commit-disabled restored service in a new private-kubeconfig kind cluster/PVC. The [nine-group local synthetic receipt](assets/witness-recovery-synthetic.json) covers nonempty history, no overwrite, wrong-key/corruption rejection, observed network denial before authority transfer, pin/credential/TLS failures, pod replacement and exact fixture cleanup. Early age-file/client-image/admission failures are retained with their corrections in the guide. Same-host testing does not confirm independently administered or off-device recovery; original TLS/service-config restoration remains outside this profile.


The [retained working-backup receipt](assets/witness-recovery-working.json) passed the same nine groups at original genesis, with source/witness continuity, preserved default context and private fixture cleanup. Keys/PINs were not rotated and no working service was restarted/enrolled. The age identity stayed on the host; only restored witness state and disposable TLS/verifier material entered the isolated copy. The original frozen custody pack remains unchanged.


## Original TLS and service configuration recovery

The [extended recovery profile](tls-config-recovery.html) has [13-group synthetic](assets/witness-config-recovery-synthetic.json) and [13-group retained-configuration](assets/witness-config-recovery-working.json) receipts. It validates the original CA/server key pairs and independently trusted certificate fingerprints, uses the restored leaf in a commit-disabled isolated witness, verifies recovered writer/observer credentials, checks relocated collector readiness against a synthetic metadata source, and separately checks the archived auditor on the reviewed host loopback source. Negative trust/name/credential/expiry/role and archive/reference cases reject. Original services, keys/PINs, profile, source/witness state and default context were preserved; temporary resources were removed. Off-device custody and actual enrollment remain unconfirmed. The original signing-state profile still has its own narrower fixture-TLS receipts.


The first original-configuration CI run passed both recovery profiles but hit an unrelated provider-fixture namespace race before provider tests started. [The correction and receipts](tls-config-recovery.html#qualification-evidence-and-remaining-gates) record an explicitly created token-disabled fixture account, unchanged provider assurance gates, a passing local EC-provider regression and exact private-cluster cleanup.


## P1 partitioned witnessed recovery

The [P1 profile](p1-witness-recovery.html) and [seven-group local receipt](assets/p1-witness-recovery-qualification.json) cover two independently witnessed synthetic realms through enrollment, encrypted whole-partition backup/cold recovery, fresh owner-bound admission, independent journal verification, cross-partition denial and recovered-process restart. Representative RSA, EC, AES, HMAC, ML-DSA and ML-KEM profiles retained their keys/attributes and fixture PIN state; persistent lockout survived. Realm/witness/journal/outage failures reject, and original synthetic writers are fenced. Go cases cover interrupted resume, scope/metadata changes and invalid baseline substitution. Original working source/witness state, default context and keys/PINs were preserved; owned storage/cluster resources were removed. The separate [P2 profile](p2-witness-recovery.html) adds 14 groups for sign-only keys and fresh grants. Off-device custody, remote acceptance and production promotion remain gated.

## P2 witnessed recovery

The [local 14-group receipt](assets/p2-witnessed-recovery-qualification.json) exercises a reviewed version-3 enrollment plan, exact P2 mode/realm/application binding, real RSA and ML-DSA signing, authenticated format-2 snapshot, post-snapshot per-key audit, wrong UID/stale-journal/corrupt-archive rejection, old-source fencing, archived-access and grant revocation, and explicit owner/admission/regrant before independently verified signing resumes. Go race tests add wrong witness, unknown key attribution, unreviewed startup denial and key-lifecycle changes after the snapshot. The private cluster and PVCs were cleaned and the working lab remained local. See the [operator runbook](p2-witness-recovery.html) for commands and recovery-point limits.


## Isolated TLS renewal and collector rotation

The [renewal qualification guide](tls-credential-renewal.html) exercises a controlled witness leaf/key replacement under unchanged CA/signing trust, finite collector credential activation/expiry/revocation/recovery, failure visibility and verified journal continuity in a private disposable Kubernetes cluster. It leaves working keys, PINs, credentials, profiles and PVCs unchanged. Hot reload, zero downtime, issuer/signing-key rollover, off-device custody and working-lab activation remain separate gates.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
