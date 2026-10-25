Blurb: Save access privately, establish individual administrators, verify recovery, and finish setup without losing keys.

Already have an administrator running the service? Follow [Join an existing lab](join-existing-lab.html) for access approval, roles, credential delivery, connection setup and your first verified operation.

## Before you start

**Implemented:** guided console status and a CLI that saves a credential before activating it. This walkthrough uses the lab at `http://127.0.0.1:8084`, a running deployment, and access to its selected Kubernetes context. Follow [start, stop and status](lifecycle.html) first. The host CLI requires the Go version pinned in `go.mod`; lifecycle and recovery helpers require Python 3. Build the host CLI from the checkout:

```sh
make cli
mkdir -p "$HOME/.config/hsm-lab"
chmod 700 "$HOME/.config/hsm-lab"
HSM_CONTEXT=$(cat .lab/kube-context)
```

Credential files contain plaintext secrets with owner-only permissions. Use an encrypted disk and your organization’s secret storage. Keep them outside the checkout. The service stores authentication hashes, expiry and generation metadata; it cannot reveal an issued credential again. Token PINs and age backup identities are separate secrets.

## 1. Save bootstrap access

The bootstrap file is inside the HSM container’s `/data` volume. Reading it with `cat` prints terminal output; it does not create a file on your laptop. Pipe it directly into the saving command:

```sh
kubectl --context "$HSM_CONTEXT" -n hsm-lab exec deployment/hsm-lab -c hsm -- cat /data/bootstrap-admin.key |
  bin/hsmctl --url http://127.0.0.1:8084 --token-stdin credential save \
    --output "$HOME/.config/hsm-lab/bootstrap.key"
```

**Expected:** the CLI verifies API access, writes a new mode-0600 file, flushes and reads it back, then prints its location. It never prints the credential. Existing files and symlinks are rejected. Verify without printing the secret:

```sh
ls -l "$HOME/.config/hsm-lab/bootstrap.key"
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file "$HOME/.config/hsm-lab/bootstrap.key" credential status
```

Fresh installations expire bootstrap access after 24 hours. Upgrading an existing installation preserves its old credential and no-expiry status; rotate or retire it explicitly. If bootstrap access has expired or is lost, use [management recovery](credential-recovery.html).

## 2. Establish your own administrator

Choose a unique individual name; the following uses `lab-owner`:

```sh
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file "$HOME/.config/hsm-lab/bootstrap.key" credential onboard \
  --name lab-owner --role administrator --ttl 2160h \
  --output "$HOME/.config/hsm-lab/lab-owner.key"
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file "$HOME/.config/hsm-lab/lab-owner.key" credential status
```

**Expected:** verified activation, role `administrator`, state `active`, and an expiry 90 days after activation. A `.pending.json` file beside the credential holds a non-secret activation ticket. Keep the pair until activation is verified. A pending credential cannot authenticate normal API calls. The CLI saves both files before activation; if saving fails, existing access remains valid. See [resume activation](credentials.html#resume-an-interrupted-activation).

Choose a recovery model: another individual administrator supports online recovery, while a verified trusted-cluster recovery path supports a single-administrator lab with brief downtime. Create operator and auditor identities as needed using `credential onboard` with the appropriate `--role`. Each identity gets its own file. Deliver credentials using an approved secret-transfer channel; deleting your local delivery copy does not revoke access. People must rotate received credentials into their own private storage.

## 3. Verify recovery and finish setup

Rehearse [recovery](credential-recovery.html) using a disposable identity first. Sign into the console using the individual credential from your own private file or secret manager. **Access & onboarding** shows expiry, generation, setup instructions and identity status. The console never stores the credential in local storage; its HttpOnly cookie lasts up to 30 minutes and never beyond credential expiry.

Record setup completion without retiring bootstrap:

```sh
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file "$HOME/.config/hsm-lab/lab-owner.key" credential setup-complete
```

Save a persistent credential selection before retiring bootstrap. This profile contains the absolute credential path and selected cluster context, never the credential value:

```sh
./scripts/labctl configure --credential-file "$HOME/.config/hsm-lab/lab-owner.key"
make status
```

The private `.lab/management-profile.json` survives terminal sessions and reboots. Status, audit, probe, monitoring and diagnosis use it automatically. An explicit `HSM_CREDENTIAL_FILE` overrides this selection. A missing, invalid or mismatched configured credential fails visibly instead of falling back to bootstrap. Reconfigure the profile after rotating into a new filename. A fresh checkout needs configuration again; credentials saved outside the checkout survive its deletion.

When individual access, recovery and the profile have been verified, optional retirement requires the explicit flag:

```sh
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file "$HOME/.config/hsm-lab/lab-owner.key" \
  credential setup-complete --retire-bootstrap
make status
make audit
make probe
```

**Expected:** bootstrap bearer access and bootstrap console sessions fail. The file `/data/bootstrap-admin.key` remains on disk as an invalid credential; its presence does not mean it grants access. Setup completion requires a verified, expiring, non-bootstrap administrator. It cannot retire its own bootstrap access.

The management profile or explicit `HSM_CREDENTIAL_FILE` selects the individual credential through the loopback website connection. Start the website with `make start` before authenticated observations. Only an unconfigured lab uses the original in-container bootstrap file. Qualification scripts that explicitly depend on bootstrap must run in a disposable namespace after retirement.

## Verify and clean up

Check the current credential status, successful and rejected authentication, and lifecycle audit entries. Never copy raw credentials into evidence. [Qualification evidence](credential-verification.html) describes what was exercised. Revoke disposable identities before removing them, and remove obsolete credential files from your secret storage after verified rotation. Filesystem removal does not promise forensic erasure.

## Implications of completing setup

Your new administrator has management authority; token key use still requires the appropriate user/SO PIN. Rotation and recovery invalidate that identity’s older bearer credentials and console sessions. Bootstrap retirement revokes bootstrap access without deleting its identity, audit history, token keys or PINs. The old bootstrap file remains on disk but no longer authenticates.

Normal individual credentials expire after 90 days by default; rotate before expiry and update the saved selection when the filename changes. No automatic renewal or notification delivery is configured. FileVault or other host disk encryption protects files at rest; owner-only files remain plaintext to authorized processes while the computer is unlocked.

Keep a tested recovery path outside the administrator file itself. Another active administrator can recover access online. A trusted cluster operator can recover an existing administrator with the service stopped; that procedure briefly interrupts the lab and invalidates PKCS#11 sessions. Record where credentials are held, avoid unapproved synchronization or sharing, and keep token backup/recovery separate.

## Rotation reminders

Use [PIN and credential reminders](reminders.html) for a personal 30-day rotation schedule, seven-day warnings, console notices and an optional Codex desktop check. Reminders store dates, not PINs, and never change secrets automatically. Unknown PIN dates remain explicitly unknown.

## Preserve onboarding through future migration

The [evolution plan](hsm-evolution.html#preservation-and-migration-contract) retains current identities, credential lifecycle, token PIN state, audit, lockouts and reminder metadata during an approved migration. This planning update performs no rotation, recovery or bootstrap change. New authentication/partition/external-access controls will require their own onboarding instructions and tested rollback before they are enabled.
