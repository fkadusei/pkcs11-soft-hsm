Blurb: Enable PQC deliberately, provision protected keys, inspect evidence, and prove their recovery.

## Deploy the qualified engine and transport together

The release-tag SoftHSM 2.7.0 does not implement PQC. This slice pins an upstream development revision, `9ad87341c94ffdf1364ecf27b715475e0d80b0dd`, plus p11-kit revision `b4e0b5ac1c3f47932ce5c00bd7f55b6d5c3eb4e2`. Source archives and the transport's build-generator submodule are checksum verified. The build explicitly enables ML-DSA and ML-KEM and fails if OpenSSL lacks them.

Follow [the upgrade runbook](operations.html): retain current images, make an encrypted backup and keep its age recovery identity separately. Stop client activity, then run from the checkout:

```sh
make images
make deploy
make start
make status
```

Expected: the same PVC remains bound, the workload is ready and status identifies `SoftHSM 2.7.0+pqc.9ad87341`. This label distinguishes the pinned development build from the 2.7.0 release even though upstream still reports that release number internally. The deployment remains one replica with Recreate strategy. Never run two engine versions concurrently against the same token store.

## Enable mechanisms on existing installations

Existing stored policies are preserved on upgrade; newly available mechanisms are not silently authorized. Fresh stores include the four PQC mechanisms in their default allowlist. Security-officer or administrator authority is required to replace policy.

Use the CLI with your private management credential file. Save the original policy before changing it:

```sh
umask 077
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/officer.key policy > /tmp/policy-before.json
python3 - <<'PY'
import json
from pathlib import Path
p=json.loads(Path('/tmp/policy-before.json').read_text())
p['mechanisms']=sorted(set(p['mechanisms']+[15,23,28,29]))
Path('/tmp/policy-pqc.json').write_text(json.dumps(p))
PY
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/officer.key \
  request PUT /api/v1/policy /tmp/policy-pqc.json
```

This preserves the PIN limit, import policy, extractability policy and existing mechanism choices. Keep `allow_import` and `allow_extractable` false for the PQC lab. Removing the four mechanisms later prevents future PQC operations; it does not delete existing keys or turn them into classical keys.

## Provision persistent keys

The console's Tokens & keys page offers `ML-DSA` and `ML-KEM` with a parameter-set selector. Private keys default sensitive and non-extractable. Key inventory shows the algorithm and parameter set alongside the durable ID.

The CLI uses the same authorized management endpoint. Prepare a request file privately; the following JSON shape is an example, not a command containing real credentials:

```json
{"pin":"YOUR_USER_PIN","label":"service-signing-pqc","algorithm":"ML-DSA","parameter_set":"65","extractable":false}
```

```sh
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/operator.key \
  request POST /api/v1/tokens/TOKEN_SERIAL/keys /private/path/key-request.json
```

For ML-KEM use `"algorithm":"ML-KEM","parameter_set":"768"`. Omit `bits`. Remove the request file after submission. Record the returned stable ID, token serial, parameter set, public-key fingerprint and intended use. PINs must never go in Git or shell command arguments.

## Verify before activation and rotation

Run [lab 06](lab-pqc.html) to prove both positive and negative cryptographic behavior. The test examples use disposable session keys. For persistent application keys, reopen objects by `CKA_ID`, then perform the same signature or KEM confirmation check. A successful key-generation response is not proof of application interoperability.

Rotate by generating a new key pair and ID, publishing the authenticated public key, validating the consuming protocol, switching application selection and observing audit. Retain the old key only for the intended transition window. PQC keys cannot replace RSA/EC certificates or TLS keys without protocol and client support.

## Backup, restore and version boundaries

The age-encrypted backup includes PQC engine objects, key attributes and policy. It excludes the external recovery identity. The manifest identifies the exact supported engine profile. Restore validates a staging store before activation, invalidates existing sessions and preserves management identities, audit history and persistent lockout state.

The current build accepts its own profile and the original `SoftHSM 2.7.0` backup format for forward recovery. Unknown profiles are rejected. The old release cannot restore a new PQC-profile archive; use a pre-upgrade backup and old images for rollback. Read [recovery](recovery.html) and verify restored PQC operations by stable ID. Do not assume that successful classical restore proves PQC restore.

## Observe, disable and reset

`C_GenerateKeyPair`, `C_SignInit`, `C_Sign`, `C_EncapsulateKey` and `C_DecapsulateKey` appear in audit with outcomes and mechanism numbers. Use `make audit`, `make logs`, `make diagnose` and `make status`. Auditors can inspect evidence without cryptographic privileges. An audit or policy failure blocks PQC just as it blocks classical operations.

Run `make qualify-pqc` only with exclusive lab access; it uses disposable keys but tests whole-store backup activation and gateway restart. The harness restores the prior mechanism policy in a `finally` block. On interruption, inspect audit, run the [failure reset procedure](lab-failures.html) and restore `/tmp/policy-before.json` if required. Do not reset the token PVC to recover connectivity.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
