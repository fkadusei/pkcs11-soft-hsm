Blurb: Enforce intended use, keep exceptions explicit, and rotate keys without confusing policy changes with attribute changes.

## Restrictive defaults

The gateway defaults private and secret keys to private, sensitive, and non-extractable. It rejects templates that weaken those protections while the restrictive policy is active. Private/secret imports are disabled until a security officer explicitly enables the lab policy.

The mechanism allowlist is checked against the actual engine capability list. Unknown mechanisms cannot be enabled through the API. Discovery reports the filtered supported list, including transport constraints.

## Make an intentional lab exception

Read the current policy before changing it:

```sh
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/officer.key policy
```

The JSON contains `pin_limit`, `allow_import`, `allow_extractable`, and the mechanism list. Update the complete policy rather than accidentally replacing its mechanism set. The console preserves the displayed list while changing its exposed controls.

A wrapping lab needs permission to **create an extractable disposable key**. Enabling that policy does not make an existing key extractable. Import and export are independent choices; enable only those needed for the exercise, then restore the restrictive policy.

## Changes during cryptographic operations

The API waits for a gap with no active engine call before accepting a policy update. The gateway remembers the initialized mechanism and checks subsequent operation calls under the current policy. Session handles are not authorization grants that override later policy changes.

## Rotation procedure

1. Generate a new key with a new stable ID and required attributes.
2. Perform a known operation and independent verification with the new key.
3. Update the application's configured object ID and reconnect it.
4. Confirm traffic uses the intended new key and retain a bounded rollback route.
5. Back up the required recovery state, then retire the old objects according to your policy.

A label such as `current-key` is convenient but does not by itself prove which private key was used. Keep the durable ID and relevant application evidence.

## Destruction and software zeroization

Deleting a key removes the engine object from the live store. It does not erase backups or guarantee that previous bytes cannot be recovered from host storage or memory. The simulator teaches lifecycle procedure; it does not claim hardware zeroization properties.
