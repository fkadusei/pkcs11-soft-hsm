Blurb: Connect through PKCS#11, keep private keys behind the boundary, and verify application behavior independently.

Already have an administrator running the service? Follow [Join an existing lab](join-existing-lab.html) for access approval, roles, credential delivery, connection setup and your first verified operation.

For the opt-in isolation experiment, follow the [P1 partition prototype](partitions.html): separate stores and administrator domains, registered application admission, revocation and verification. The default working lab remains on its existing access model.

For disaster-recovery rehearsal, follow [complete platform recovery](platform-recovery.html): a consistent encrypted engine/management snapshot, fresh storage, reviewed access and verified key continuity.

For opt-in P1 access, use [partition membership and console administration](partition-membership.html). Credentials, membership, application admission and token PINs have separate jobs.

Use [P1 load and failure qualification](p1-load-qualification.html) to reproduce the declared concurrent-client profile and interpret cleanup/resource evidence before adoption.

## Your learning path

Start with [the local lab](quickstart.html), then work through these stages. Each one adds a responsibility your application must handle.

| Stage | Work | Evidence to keep |
|---|---|---|
| Discover | Load the module; enumerate tokens and mechanisms | Selected token serial and supported parameter profile |
| Authenticate | Open a session and log in as the token user | Correct PIN accepted; incorrect PIN rejected |
| Create | Generate a private/public key pair with intended attributes | Stable object ID, sensitivity, and extractability |
| Use | Sign data and verify outside the module | Valid signature accepted; modified message rejected |
| Integrate | Run Python, Go, and Java examples | Binding versions and consistent behavior |
| Recover | Handle restart and token unavailability | Reconnection behavior without stale handles |

## Load the gateway module

The client container exports:

```sh
HSM_PKCS11_MODULE=/opt/p11-kit-client.so
P11_KIT_SERVER_ADDRESS=unix:path=/run/gateway/pkcs11.sock
```

Use these values in application configuration. Do not hard-code an engine path or token directory. A PKCS#11 module is a native library, not the REST management API. The REST API provisions and observes the lab; your application uses standard PKCS#11 operations.

## Learn the lifecycle

The normal sequence is **initialize module → discover token → open session → login → find or generate key → initialize operation → execute → logout → close session → finalize**. Use cleanup paths that run when an operation raises an error.

Read [sessions](sessions.html) before adding concurrency. Read [attributes](objects.html) before writing import, copy, or wrapping code.

## Verify outside the boundary

A module verifying its own signature is useful but incomplete evidence. The supplied examples also reconstruct the public key and verify with another implementation. They deliberately change the message and require verification to fail.

For encryption, verify the authenticated plaintext independently and test rejection of a modified authentication tag. For derivation, compare an independently computed result without assuming that a returned object handle proves the result is correct.

## Run the examples

Follow [the integration guide](integration.html) for PIN-file preparation and the exact container commands. Then complete [signing](lab-signing.html), [PKI](lab-pki.html), and [encryption](lab-encryption.html).

The hardware migration exercise changes module configuration and requalifies mechanisms. It does not copy a non-extractable private key out of the simulator.

## Add post-quantum workflows

Read [ML-KEM and ML-DSA](pqc.html), then run [lab 06](lab-pqc.html). Use ML-DSA for signatures and ML-KEM for key establishment. Verify signature failures and key-confirmation mismatches as well as successful results. The Python native 3.2 example is the qualified application path; Go management generation does not imply that the existing Go or Java application examples support PQC.

## Discover algorithms and inspect evidence

Use [the algorithm probe](probe.html) to inspect the live gateway capability list, key types and successful operation evidence. Keep mechanism availability, existing key metadata and observed execution separate. Read the query/legacy evidence boundaries before using usage counts as application assurance.

## Integrate an external API probe

Build `make external-probe` or copy the independent `clients/hsm-probe` Go module outside this checkout. The standalone binary uses only authenticated HTTP(S), with no module, engine or Kubernetes runtime dependency. [The external-client guide](external-probe.html) includes JSON integration examples, report validation, readable PQC names and verification steps. Keep API evidence scope and historical ambiguity in your downstream tool.

## Manage individual access

Start with [guided onboarding](onboarding.html). Use [credential lifecycle](credentials.html) for private saving, rotation, explicit expiry, session invalidation, verification and cleanup. Follow [management recovery](credential-recovery.html) for lost or expired access. The [credential evidence register](credential-verification.html) distinguishes host checks, isolated recovery and preservation of the working lab.

## Rotation reminders

Use [PIN and credential reminders](reminders.html) for a personal 30-day rotation schedule, seven-day warnings, console notices and an optional Codex desktop check. Reminders store dates, not PINs, and never change secrets automatically. Unknown PIN dates remain explicitly unknown.

## Prepare for the planned access model

The [HSM evolution plan](hsm-evolution.html) proposes application identities, partition membership and later per-key permissions on the actual native path. Current examples still use the qualified socket/PIN model; management credentials do not authenticate native calls. External transport and optional HTTPS crypto operations are design work, not alternative endpoints to try today. Keep module, token and mechanism selection configurable and preserve explicit errors rather than adding software-key fallback.


## Use P2 sign-only keys

The [P2 per-key guide](key-permissions.html) covers trusted logical identities, explicit application signing grants, runnable independent RSA verification, ML-DSA qualification, denial handling and cleanup. Enable it only on fresh disposable P1 stores; existing examples retain their current access model.


## Qualify P2 under concurrent use

The [P2 load/failure profile](p2-load-qualification.html) measures six RSA/ML-DSA cohorts and checks per-key access loss while other keys keep signing. Reproduce it in disposable Kubernetes storage; preserve source-bound receipts and independent verification.


## FIPS readiness planning

Read [FIPS readiness and target levels](fips-readiness.html) for the proposed Level 1 software-module target, Level 2 feasibility boundary and the required module/provider, approved-service, deployment and laboratory evidence. Current deployment status is unvalidated.


## FIPS provider-foundation rehearsal

Follow [the provider-foundation procedure](fips-readiness.html#run-the-provider-foundation) for the isolated build, thirteen acceptance checks, early profile-admission failures and evidence interpretation. The guide records the remaining native routing and validation gates.


## Provider-aware ECDSA and ECDH

Follow [native EC provider qualification](fips-ec-provider.html) for P-256/P-384 signing, ECDH, independent verification, injected failures and persisted-key continuity. The normal lab uses the default provider. The candidate FIPS provider runs only in disposable qualification state. Status identifies `provider-ec-v1`, while the product's validation status remains unvalidated.


## Operational assurance programme

The next delivery sequence is witnessed audit, secure scanner access, broader per-key controls and quorum, then qualified failover. The [witnessed-audit guide](witnessed-audit.html) records the first milestone's protocol, local/remote trust boundaries and acceptance gates. The bounded P3 audit profile has passed local qualification. Later milestones retain their individual gates. Existing lab instructions continue to apply.

## Existing audit history and recovery

Applications retain their PKCS#11 module and token authentication sequence after enrollment. They must reconnect after maintenance. Use [the adoption/recovery guide](audit-adoption.html) for fourteen-group evidence, independent baseline verification, protected-key continuity and archived-access rejection. A historical baseline is not evidence of witnessed execution at its original time. After uncertain outcomes, inspect the journal before retrying a mutation. The default lab remains in local audit mode.

## Continuous audit custody

Use [continuous audit retention](audit-retention.html) for the read-only collector, private credential setup, start/stop/status commands, bounded journal API, health/metrics alerts and recovery from retained event bodies. Copying is asynchronous and a missing tail still blocks strict recovery. The local rehearsal models separate ownership; the working lab remains in local audit mode until explicit adoption.


## Dedicated external scanner access

Use [the secure scanner guide](secure-scanner.html) for the opt-in mTLS listener, certificate-bound machine credentials, narrow scopes, private staged saving, rotation/expiry/revocation, request limits and independent probe verification. The profile requires an unpartitioned witnessed store and has a separate OpenAPI. Human console credentials and token PINs keep their existing workflows. Installing the code does not enable a listener for the working lab.


## Working-lab activation preparation

Follow the [working-lab activation plan](activation-plan.html) for fresh encrypted backup custody, isolated recovery acceptance, existing-key/PIN preservation, operator decisions and ordered enrollment/retention/scanner gates. Preparation does not bind the live store or publish an endpoint. A witnessed full restore against the live witness fences its older writer and is not a parallel rehearsal.


## Dependency supervision and activation preflight

Use [startup supervision and preflight](supervision-preflight.html) for stage-specific readiness, pinned witness/collector profiles, image checks before maintenance, owned-child recovery and opt-in boot templates. The default local lab is unchanged; configuring supervision does not enroll a store. Metadata reads can advance audit observations, but the preflight changes no keys, PINs, roles, policy or workload state.


## Current working-lab staging boundary

The [recorded staging and recovery procedure](activation-plan.html#recorded-dependency-staging-and-refreshed-recovery) now covers a separate TLS witness/PVC, a securely saved finite collector auditor, private draft profile and refreshed encrypted backup/recovery rehearsal. Existing token keys/PINs and human access remain intact. The source still uses local audit, the collector is not running, and the draft is not selected for startup. Off-device custody is explicitly unconfirmed; live enrollment and post-enrollment recovery evidence remain separate acceptance gates. Use `preflight --profile FILE --stage activation --json`; a nonzero result for the documented custody/future-catch-up gates is expected at this stage.


## Operational health and owner acceptance

Use [operational acceptance and alerts](operational-acceptance.html) for read-only health, sanitized/deduplicated notification attempts, private non-installing startup/health drafts and synthetic network-enforcement qualification. Actual desktop display, host-job registration, login/reboot and off-device custody remain explicit owner gates. The working source stays in local audit mode and the collector stays off until separately accepted enrollment.


The [authorized macOS acceptance](operational-acceptance.html#authorized-macos-startup-job-acceptance) now records a temporary synthetic startup job running and being removed, with the working source preserved, plus owner-confirmed interactive desktop delivery. Generated drafts pin their selected port. Working-job installation and server-only restart later passed; actual macOS login/reboot, unattended delivery and off-device custody remain open. See [current working acceptance](operational-acceptance.html#working-installation-and-server-only-acceptance).


## Off-device recovery custody

Use [the two-drive custody guide](offdevice-custody.html) for the prepared encrypted platform/witness/config payload set, separate existing recovery identity/PIN custody, independently trusted inventory digest, safe byte/decryption checks and copied-media cold-recovery acceptance. Preparation leaves the live source local and does not copy to an unapproved destination or mark custody complete. A pre-enrollment format-1 kit must later be refreshed for the witnessed format-2/journal recovery contract.


## Isolated witness recovery qualification

Use [isolated witness recovery](witness-recovery.html) for authenticated witness-only restore, original signing identity/checkpoint continuity, commit-disabled inspection, measured network denial, disposable-pod restart and exact resource cleanup. It uses a private Kubernetes cluster and never enrolls or restarts the working lab. Local same-host testing does not confirm off-device custody or recovery of the separately encrypted TLS/service configuration.


## Original TLS and service configuration recovery

Use [the original TLS/service recovery profile](tls-config-recovery.html) to restore the original CA/leaf identity, service credentials and unselected activation draft into private disposable storage. It verifies original trust, exact byte preservation, explicit fixture-only relocation, credential lifecycle rejection and restart/cleanup. This does not enroll the working source, start its collector or confirm unavailable off-device custody.


## P1 partitioned witnessed recovery

The [P1 witnessed recovery profile](p1-witness-recovery.html) covers one immutable partition/application set per original stream, explicit restore/resume ID+UID confirmation, archived-authority revocation and fresh owner-bound native admission. Qualification uses synthetic private Kubernetes stores and never enrolls or restores the working lab. P2 logical-key recovery, independent remote/off-device custody and production promotion remain gated.


## Isolated TLS renewal and collector rotation

The [renewal qualification guide](tls-credential-renewal.html) exercises a controlled witness leaf/key replacement under unchanged CA/signing trust, finite collector credential activation/expiry/revocation/recovery, failure visibility and verified journal continuity in a private disposable Kubernetes cluster. It leaves working keys, PINs, credentials, profiles and PVCs unchanged. Hot reload, zero downtime, issuer/signing-key rollover, off-device custody and working-lab activation remain separate gates.


## Stateful signature profile

Use the [first native LMS/XMSS operation](stateful-signatures.html#developer-first-native-operation) for generated token keys and single-part signing, then [management creation and inspection](stateful-signatures.html#developer-management-creation-and-inspection) for authenticated inventory and remaining-signature budgets. The explicit unpartitioned witnessed profile is required. Follow the [verification procedure](stateful-signatures.html#evidence) for concurrent clients, buffer retries and negative cases; a retry after an uncertain operation must consume a new leaf. The working local-audit lab is unchanged, and P1/P2 combinations remain unsupported.

For an existing token key, run `examples/stateful/use.py` with an exact token serial and 16-byte object ID. For planned replacement, `examples/stateful/rotate.py` creates a new public identity and verifies it independently while leaving application trust and old-key retirement to the operator. Follow [lab 07](lab-stateful-rotation.html) for the exact API calls and expected warning, critical and cutover results.
