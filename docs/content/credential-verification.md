Blurb: Qualification scope for onboarding, credential saving, replacement, expiry and management recovery.

## Source-level checks

**Tested:** private file creation uses mode 0600, exclusive creation, write/flush/read-back verification and directory synchronization. Symlink input/output and exposed input files are rejected. CLI tests verify saving precedes activation, output collisions leave old access valid, and a saved ticket can resume an uncertain activation.

Store/API tests cover pending credentials without normal authority, activation, idempotent retry, superseded issues, expiry, revocation, administrator-only recovery, unchanged role, stale-login races, cookie invalidation, cookie expiry clamping, no-expiry migration, bootstrap retirement, data-lock exclusion, offline recovery, secret-free audit entries and audit-intent failure.

```sh
make check
```

## Recorded local results

**Tested on Linux ARM64 with the Darwin ARM64 host CLI:** nine credential workflow checks passed in the working `hsm-lab`, using a uniquely named disposable auditor that was removed afterward. Ten lifecycle checks and eight recovery/preservation checks passed in isolated storage, including bootstrap retirement, running-service lock refusal, stopped-service recovery and a 24-hour replacement administrator. The isolated namespaces and recovery pods were removed after verification.

All 11 classical, four PQC and nine probe regression groups passed on the credential-enabled images in disposable storage. The standalone external client passed six checks against the upgraded working API, including authenticated metadata for the existing RSA proof token. Host source checks passed, and the onboarding/docs views passed read-only browser checks at 390px, with searchable credential concepts and persisted themes.

The working lab retained all 10 tokens and its original claim, five RSA-2048 public objects and the one confirmed sensitive/non-extractable RSA private object. The known key signed through the gateway and verified independently before and after deployment. Existing identities and bootstrap access were preserved. Other private/secret objects were not enumerated without their PINs; six is a confirmed minimum object count, not a complete inventory.

## Live lab workflows

The live qualification script creates uniquely named disposable identities and removes them afterward. It exercises CLI issuance, private files, rotation, old bearer/cookie rejection, expiry, recovery, revocation, role denials, and retained-history audit inspection. It compares the visible token/key inventory before and after. The exact working-lab key total remains unknown without all token PINs.

```sh
python3 tests/qualify_credentials.py --url http://127.0.0.1:8084 \
  --credential-file /private/path/admin.key --output outputs/credential-qualification.json
```

Run the complete isolated recovery proof with local images already loaded:

```sh
make cli
python3 tests/qualify_credential_recovery.py --context "$(cat .lab/kube-context)" --crypto-regression
```

It creates and deletes only its own uniquely named qualification namespace, uses private temporary credentials, generates a disposable protected RSA key, proves recovery and role/expiry behavior, and records image IDs. The optional flag also repeats classical/PQC/probe suites there. CI runs the isolated lifecycle/recovery proof after its normal cryptographic gates.

Bootstrap retirement and all-administrator offline recovery require an isolated namespace with a disposable claim. Do not retire the working bootstrap or expire existing administrators for a test. The recorded evidence file identifies the context, namespace, image and checks actually executed.

## Qualification boundaries

Private files are plaintext; file permissions do not provide an encrypted secret vault or protection from trusted host/cluster administrators. Browser checks inspect onboarding presentation and documentation; credential mutations are verified through the real API and CLI. Software file removal does not promise forensic erasure. No notification delivery, automatic renewal, external identity provider or hardware recovery ceremony is claimed.

Results are recorded in the [evidence register](verification.html) and `docs/evidence/latest.json`. Rebuild/deploy the documentation image to publish changes to the running site.

## Persistent selection and completed onboarding

The saved management profile passed host tests for durable private storage, explicit-environment precedence, context/namespace matching, malformed and exposed files, symlink rejection, and refusal to fall back to bootstrap. Working-lab onboarding verified an individual administrator’s real console login, stopped-service recovery, rejection of previous credentials/cookies, protected RSA key continuity, original PVC retention, and fresh status/audit/probe processes before and after bootstrap retirement. The console shows completed setup with the actual bootstrap state rather than first-time bootstrap commands. Per-user credential files and the enrollment receipt remain outside source control.
