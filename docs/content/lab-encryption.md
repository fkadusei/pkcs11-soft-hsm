Blurb: Verify authenticated encryption and learn why wrapping requires explicit export permission.

## Begin with the boundary

Encryption and signing use different key attributes and mechanisms. A signing key does not automatically become an encryption key. This lab uses disposable AES keys and an explicit wrapping exception.

Prepare the token and PIN file as in [the integration guide](integration.html), then run:

```sh
python3 /opt/examples/python/encrypt.py
```

The example generates a non-extractable session AES-256 key, obtains a fresh nonce, encrypts with GCM, and decrypts the result through PKCS#11. It modifies the authentication tag and requires rejection.

## Understand GCM

Keep the nonce, ciphertext, authentication tag, and required additional authenticated data with the encrypted record. The nonce must be unique for each message under the same key. Additional data authenticates context such as a record type; it is not encrypted.

An authentication failure must not return trusted plaintext to the caller. Do not handle it as a warning and continue processing the record.

## Understand envelope encryption

Envelope encryption uses a data-encryption key for the payload and a wrapping key to protect that data key. The application stores the wrapped data key with the encrypted record. During decryption, the permitted unwrap operation recreates a key object for use, rather than necessarily returning raw key bytes to the application.

The full qualification suite exercises RFC 3394 wrapping and unwrapping through the same gateway. An extractable disposable data key can be wrapped under an explicit lab exception. A protected non-extractable key must fail to wrap.

## Enable a wrapping exercise

A security officer reads the current policy, enables the required disposable-key exception, and records the reason. Create the data key with `CKA_EXTRACTABLE=true` at creation time. Keep the wrapping key protected. Restore the restrictive policy after the exercise.

With import and extractability explicitly enabled for this disposable lab, run:

```sh
python3 /opt/examples/python/envelope.py
```

The example wraps a data key, destroys that original session object, unwraps a protected replacement, and uses it to recover the GCM payload. The wrapping key remains non-extractable. Reset the exceptions when the PASS result appears.

Do not assume a policy toggle changes the attributes of existing keys. Do not keep the exception enabled to avoid handling an export failure.

## Cleanup and evidence

Discard the session keys, restore policy, and remove temporary secret files. Keep the positive decrypt result, altered-tag rejection, permitted wrapping result, and protected-key wrapping rejection as four separate pieces of evidence.
