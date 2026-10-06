Blurb: Decide what a key may do, whether it persists, and which forms of export the application can request.

## Attributes are part of the design

| Attribute | What it controls |
|---|---|
| `CKA_CLASS` | Object category: public key, private key, secret key, certificate, or data |
| `CKA_TOKEN` | Persistence as a token object; false means a temporary session object |
| `CKA_PRIVATE` | Whether normal-user authentication is required to access the object |
| `CKA_ID` | Application-assigned binary identity used to find an object again |
| `CKA_LABEL` | A human-readable label; do not put secrets in it |
| `CKA_SENSITIVE` | Restricts disclosure of sensitive key attributes |
| `CKA_EXTRACTABLE` | Allows or denies export through wrapping |
| `CKA_SIGN`, `CKA_DECRYPT`, `CKA_DERIVE` | Permitted uses of the key |

Generated private and secret keys default to private, sensitive, and non-extractable at the gateway. An ordinary client cannot weaken those defaults while the restrictive lab policy is active. Changing the global policy does not retroactively make an existing non-extractable key extractable.

## Object IDs and handles

The management generator assigns a random 16-byte ID to a key or key pair and returns its hex representation. A public/private pair shares the ID. Applications may assign their own IDs, but must qualify uniqueness within their token and distinguish object class when searching.

A handle is only an application's current reference. The same object may receive another handle after reconnection. The management database does not store handles as durable identifiers.

## Import and wrapping labs

Private/secret import is disabled by default. For a disposable interoperability exercise, a security officer can enable the explicit import policy. A wrapping exercise also needs a key created as extractable under the lab policy.

Wrapping encrypts an exportable key with another key. It does not override `CKA_EXTRACTABLE=false`. Verify that protected keys fail to wrap, even when another key has `CKA_WRAP=true`.

## Copy, modify, and destroy

The underlying engine enforces read-only and irreversible attribute transitions. The gateway additionally rejects attempts to weaken protected attributes under the restrictive policy. Destroying a matching management-generated ID deletes its associated objects; the console requires the ID to be typed again.

For rotation, create a new key with a new ID, move the application to it, verify both the new use and the rollback path, and retire the old key according to your recovery requirements.
