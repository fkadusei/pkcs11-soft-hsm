Blurb: Generate a session key, sign a message, and verify both the success and failure paths outside the module.

## Before you start

Deploy the [local lab](quickstart.html), provision a token named `development-signing`, and prepare the private PIN file in [the integration guide](integration.html). Work in the client sidecar shell. This exercise creates temporary session keys rather than persistent application keys.

## Run your first signature

```sh
python3 /opt/examples/python/sign.py
```

The example discovers the configured token, opens a read/write session, logs in as its normal user, and generates an RSA-2048 pair. It requests signing permission on the private key. The gateway adds its restrictive defaults before the engine creates the object.

The module signs the message with `CKM_SHA256_RSA_PKCS`. The application reads only the public modulus and exponent, constructs a public key outside the module, and verifies the signature with Python cryptography.

## Read the expected result

```text
PASS Python PKCS#11 signing; independent verification and modified-message rejection
```

That line means the correct message verified and a modified message did not. It does not assert hardware custody. Read the audit trail to connect the result to the actual module operations.

## Compare language bindings

Run `/opt/examples/go-sign`, then the Java example with the discovered slot index. Each uses the same PKCS#11 boundary and an independent verification implementation. Language bindings differ in parameter and object representations; the operation's mathematical meaning should agree.

## Inspect a persistent key

Generate a persistent RSA key in the console with a disposable label. Record its stable ID. Read its metadata and confirm the private object is sensitive and non-extractable. The full qualification suite attempts to weaken those attributes and requires a policy rejection.

## Cleanup

The examples release their session keys and close their sessions. Destroy any separately created persistent disposable key by its stable ID when you finish. Remove the temporary PIN file. Retain the PASS output and relevant audit record as exercise evidence.
