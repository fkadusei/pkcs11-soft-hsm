Blurb: Developer and operator recipes for private saving, staged activation, rotation, expiry and revocation.

## Developer contract

A management credential authorizes the HTTP API and console. It is independent of PKCS#11 user/SO PINs and key objects. An auditor can rotate its own management credential but cannot operate on private keys or issue credentials for other people.

| Action | Required authority | Result |
| --- | --- | --- |
| Read own credential or onboarding status | Any authenticated management role | Metadata only |
| Issue a new identity | Administrator | Pending credential, no active access |
| Rotate own credential | Any authenticated management role | Old access remains valid until activation |
| Recover another identity | Administrator | Pending replacement; retains its role |
| Activate a pending issue | Possession of matching pending credential | Replaces one identity’s credential |
| Revoke a credential | Administrator, different identity | Immediately denies new bearer and cookie requests |
| Recover all-admin lockout | Trusted host/cluster operator with stopped service | Time-limited administrator replacement |

Default new credential lifetime is **90 days**, maximum **365 days**. The API accepts whole-second lifetimes from 1 to 31,536,000 for deterministic expiry exercises; operators should choose a suitable normal lifetime. Expiry uses server UTC. No automatic renewal occurs. The activation window is 15 minutes, and lifetime starts at activation. Existing no-expiry credentials remain labeled `legacy (no expiry)` until explicitly changed.

## Save and use a credential

Follow [guided onboarding](onboarding.html) for bootstrap capture without terminal output. Read private files with `--token-file`, or stream an existing credential using `--token-stdin`. Do not put secrets in command arguments, URLs, shell history or shared logs. `hsmctl` refuses redirects and remote plaintext HTTP, uses normal HTTPS certificate verification, and disables environment proxy forwarding.

```sh
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file /private/path/operator.key credential status
bin/hsm-probe --url http://127.0.0.1:8084 \
  --credential-file /private/path/operator.key
```

**Expected:** metadata includes name, role, generation, state, creation/activation timestamps and expiry. The [external probe](external-probe.html) uses the same expiring credential without Kubernetes access. For migrated identities, creation/initial activation timestamps record lifecycle metadata adoption, not the unknown original credential issuance time.

## Rotate access

```sh
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file /private/path/operator.key credential rotate \
  --ttl 2160h --output /private/path/operator-next.key
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file /private/path/operator-next.key credential status
```

**Expected:** the replacement file is private, activation succeeds, generation increases, and expiry is explicit. Old credentials and existing console sessions fail subsequent requests. Update external clients and `HSM_CREDENTIAL_FILE`, then remove obsolete saved copies. Requests admitted before rotation may finish; rotation does not undo completed operations or reset PKCS#11 sessions/PINs.

Verify rejection of the old credential without printing it:

```sh
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file /private/path/operator.key credential status
```

**Expected:** nonzero exit and HTTP 401. Sign in again with the new credential. A console session expires at the earlier of 30 minutes or credential expiry and is checked against the current credential generation on every request.

## Resume an interrupted activation

Do not discard files after a timeout or uncertain audit completion. The CLI writes `NEWFILE` and `NEWFILE.pending.json` before sending activation:

```sh
bin/hsmctl --url http://127.0.0.1:8084 \
  credential activate --output /private/path/operator-next.key
```

The command uses the pending credential and ticket directly; no old credential is required. Repeating activation of the current generation is safe and does not extend its expiry. An expired issue, superseded generation or revoked credential cannot be replayed to regain access. If the issue was never activated and its 15-minute window elapsed, use the still-valid old credential to issue a replacement to a new output path. Pending onboarding identities need administrator recovery or removal before reusing their name.

An issue response lost before saving cannot be recovered by the server: it stores a hash only. Reissue through the old credential or an administrator. No activation is automatically retried by the CLI.

## Expiry and revocation exercise

Use an administrator and a unique disposable auditor:

```sh
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/admin.key \
  credential onboard --name expiry-drill --role auditor --ttl 10s \
  --output /private/path/expiry-drill.key
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file /private/path/expiry-drill.key credential status
sleep 11
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file /private/path/expiry-drill.key credential status
```

**Expected:** first request succeeds; after expiry, bearer and console-cookie access fail with HTTP 401. Recover it using [the runbook](credential-recovery.html), then test explicit revocation:

```sh
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/admin.key \
  credential revoke --name expiry-drill --confirm expiry-drill
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/admin.key \
  request DELETE /api/v1/identities/expiry-drill
```

Self-revocation is refused to avoid accidentally deleting the credential authorizing the request. Use rotation for your own identity. Revocation invalidates pending issues based on the old generation. Delete or recover the identity explicitly. Clean up private drill files yourself after verifying rejection.

## API integration and failure behavior

Issue through `POST /api/v1/credentials/issues` with `name`, `role`, `ttl_seconds`; rotate through `POST /api/v1/credentials/rotate` with `ttl_seconds`. Save the returned `credential` privately and retain `issue_id`. Activate using that pending bearer and `POST /api/v1/credentials/activate` with `{"issue_id":"..."}`. Verify `/api/v1/me` with the replacement. Never persist session cookies as credential backups.

The [OpenAPI reference](api.html) inventories all routes. Lifecycle responses use `Cache-Control: no-store`. Issuance, activation, retirement, recovery and revocation are audited without raw credentials or request bodies. An audit intent failure prevents mutation; a completion failure can leave an uncertain completed mutation, so retain saved files and inspect evidence before retrying. The legacy `POST /api/v1/identities` endpoint remains compatible and returns an immediately active credential with a default 90-day expiry; use staged issuance for reliable saving.

Owner-only files protect against other ordinary local users. They are not encrypted vaults. Host and cluster administrators remain trusted, including for the offline recovery path. Token backups preserve existing management identities and lifecycle state because those are not restored from the token archive.

## Persist the management credential selection

After saving or rotating an individual credential, run:

```sh
./scripts/labctl configure --credential-file /private/path/current-admin.key
make status
```

The checkout’s private `.lab/management-profile.json` holds a context-bound reference, not the credential. Lifecycle status, audit, probes, monitoring and diagnosis reuse it across terminal sessions and reboots; explicit `HSM_CREDENTIAL_FILE` takes precedence. Configured credential errors fail visibly, without bootstrap fallback. Run `make start` to establish the website connection after reboot, and reconfigure the path after rotation or recovery.

## Rotation reminders

Use [PIN and credential reminders](reminders.html) for a personal 30-day rotation schedule, seven-day warnings, console notices and an optional Codex desktop check. Reminders store dates, not PINs, and never change secrets automatically. Unknown PIN dates remain explicitly unknown.


## Dedicated external scanner access

Use [the secure scanner guide](secure-scanner.html) for the opt-in mTLS listener, certificate-bound machine credentials, narrow scopes, private staged saving, rotation/expiry/revocation, request limits and independent probe verification. The profile requires an unpartitioned witnessed store and has a separate OpenAPI. Human console credentials and token PINs keep their existing workflows. Installing the code does not enable a listener for the working lab.
