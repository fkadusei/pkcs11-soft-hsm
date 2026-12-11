Blurb: Keep the recovery identity separate, authenticate the archive before activation, and verify the recovered key.

This page covers **token-store** recovery while retaining current management state. To recover identities, audit, retry counters, reminders, progress and partition authority as well, use [complete platform recovery](platform-recovery.html), which restores only into fresh storage and invalidates archived access. Full-platform archives cannot be uploaded to the token-store restore form.

## Generate a recovery identity

On your host, not inside the token-store volume:

```sh
go build -o bin/hsmctl ./cmd/hsmctl
umask 077
bin/hsmctl recovery-key /private/path/hsm-recovery.key
```

The command creates a private age X25519 identity with mode `0600` and prints its **public recipient**. It refuses to overwrite an existing identity. Keep the private file outside the lab PVC and outside source control.

## Create a backup

Open **Backup & recovery**, provide the public recipient, and download the `.age` result. The service creates a maintenance barrier, drains active calls, stops the gateway and its worker processes, and copies the engine store before encrypting it.

The archive includes token files, policy, format/engine version, and creation time. It excludes management credentials, cookies, PIN retry counters, lab progress, and the audit database. Backup and restore invalidate application sessions; applications must reconnect.

## Validate and restore

Provide the encrypted archive and private recovery identity, then type **RESTORE**. The private identity is used only for this request and is not persisted by the service.

Before replacing live data, the service reads and authenticates the entire age stream, validates the tar layout and manifest, rejects unsafe entries, extracts into a protected staging directory, and checks engine discovery against that directory. Wrong identities, corrupt ciphertext, traversal paths, links, duplicate entries, oversized archives, and incompatible versions are rejected.

Activation pauses the gateway and replaces the token directory. Current management identities and audit history stay current. PIN retry counters are not rolled back by the archive. Restored tokens retain the PIN state stored by the engine at backup time.

## Prove the result

Locate the recovered key by token serial, object ID, and class. Check sensitivity and extractability, perform a cryptographic operation, and verify its result independently. An object appearing in an inventory is useful but not the complete recovery proof.

Complete [the recovery lab](lab-recovery.html) before relying on a backup.

## Interrupted activation

If an activation is interrupted while `tokens.previous` exists, service startup fails closed instead of silently creating an empty token store. Preserve both stores and the audit database. Record the directories, image version, manifest, and last completed management operation before choosing a recovery action.

An operator can inspect the mounted data through a separate maintenance workload while the normal deployment is scaled to zero. Restore the verified prior token directory and matching policy, or complete activation from the validated archive. Do not delete `tokens.previous` simply to make startup pass; retain a copy until a cryptographic recovery check succeeds.

## Storage limits

The local lab caps plaintext archives at 64 MiB. Recovery uses an authenticated archive supplied to the API; it is not an automatic offsite backup service. Scheduling, retention, access control for the recovery identity, and storage-class snapshots remain operator responsibilities.

## Credential lifecycle

Management access now supports private saving, staged rotation, expiry and recovery. See [guided onboarding](onboarding.html), [credential lifecycle](credentials.html) and [management recovery](credential-recovery.html). Select an individual private file with `./scripts/labctl configure --credential-file FILE` for persistent lifecycle status, audit and probe access; `HSM_CREDENTIAL_FILE` provides an explicit override. The standalone external client accepts the same file through `--credential-file`. Token PINs and age backup identities remain separate.

## Planned custody and migration

The [preservation and recovery plan](hsm-evolution.html#preservation-and-migration-contract) does not change this archive format or recovery procedure. Future domains, provenance and quorum need new contracts and tests. Protect management identities, audit history, lockouts and reminder metadata separately; do not interpret a token-store backup as a complete platform backup or hardware cloning domain.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
