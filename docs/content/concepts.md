Blurb: Keys, tokens, slots, sessions, and the reason an HSM changes an application's relationship with secrets.

## What an HSM does

A hardware security module holds cryptographic keys and performs operations with them. An application can ask it to sign a message without receiving the private signing key. That arrangement changes both the application code and the operational responsibility: key use becomes an interface, while key custody becomes a managed boundary.

The software lab reproduces that programming model. The operating system still controls the processes and files, so its administrator remains inside the trust boundary.

## Five ideas to keep separate

| Term | Meaning | Example |
|---|---|---|
| Slot | An access location discovered through the module | An entry returned by `C_GetSlotList` |
| Token | A logical cryptographic store with authentication state | A token named `development-signing` |
| Session | A temporary connection belonging to an application | A read/write session used to create a key |
| Object | A stored or temporary item with attributes | A private key, public key, certificate, or data object |
| Mechanism | A named cryptographic operation and its parameters | RSA-PSS with a particular hash and salt length |

Slot numbers can change after initialization or restart. Token serials and application-assigned object IDs are the useful durable identifiers. Session and object handles are temporary references; storing a handle in a database does not make it reusable tomorrow.

## Public and private objects

A public key may be read so other software can verify a signature. A private or secret key normally requires user authentication and has attributes controlling its use. A certificate binds a public key to an identity; it is not the private key.

`CKA_SENSITIVE` restricts disclosure of sensitive key attributes. `CKA_EXTRACTABLE` controls whether a key may be exported through wrapping. These attributes address different paths. Learn both in [keys and attributes](objects.html).

## Three different kinds of cryptography

**Signing** proves that a key holder authorized some data. **Encryption** protects confidentiality. **Key establishment** creates a shared secret between parties. A successful signature test does not prove an encryption workflow or a secure TLS deployment.

## Two authentication systems

The console has management identities and roles. PKCS#11 has token users, including the **Security Officer (SO)** and normal user. An administrator's management credential does not automatically become a token PIN. The lab keeps these authorities separate and asks for the PIN needed by a particular token operation.
