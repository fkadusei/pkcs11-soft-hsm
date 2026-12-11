Blurb: Generate ML-DSA signing keys and ML-KEM key-establishment keys through the enforced PKCS#11 boundary.

## Choose the right operation

ML-DSA signs messages; ML-KEM establishes a shared secret. ML-KEM does not encrypt application messages or authenticate the peer. Use a protocol-defined KDF, transcript binding, authenticated peer keys and an AEAD for application encryption. The lab's HMAC challenge is a verification exercise, not a complete secure messaging protocol.

| Algorithm | Parameter sets | Default | Public key bytes | Signature / ciphertext bytes |
|---|---|---|---|---|
| ML-DSA | 44 / 65 / 87 | 65 | 1312 / 1952 / 2592 | Signatures: 2420 / 3309 / 4627 |
| ML-KEM | 512 / 768 / 1024 | 768 | 800 / 1184 / 1568 | Ciphertexts: 768 / 1088 / 1568 |

Parameter-set names are not RSA modulus sizes or security-bit counts. The management API accepts `parameter_set` as a string and rejects a nonzero `bits` field for PQC. Omission selects the middle parameter set.

## Module and interface

Clients load `/opt/p11-kit-client.so`. This is the same private Unix-socket path as the classical examples. The client receives neither the engine library nor the token-store volume.

`C_GetFunctionList` retains the legacy 2.40 table. `C_GetInterface("PKCS 11", {3,2}, ...)` returns the gateway's 3.2 table. Only the additional `C_EncapsulateKey` and `C_DecapsulateKey` cryptographic operations are enabled in this slice; unsupported message, asynchronous and authenticated-wrapping functions return `CKR_FUNCTION_NOT_SUPPORTED`. Discovery also offers a 3.0 table for compatibility. This is a subset, not full 3.2 conformance.

| Purpose | Mechanism | Decimal / hex |
|---|---|---|
| ML-KEM key pair | `CKM_ML_KEM_KEY_PAIR_GEN` | 15 / `0x0f` |
| Encapsulation / decapsulation | `CKM_ML_KEM` | 23 / `0x17` |
| ML-DSA key pair | `CKM_ML_DSA_KEY_PAIR_GEN` | 28 / `0x1c` |
| Pure ML-DSA signature | `CKM_ML_DSA` | 29 / `0x1d` |

Read the filtered mechanism list before using these values. Existing installations must follow [PQC policy enablement](pqc-operations.html). Generation uses `CKA_PARAMETER_SET` (`0x61d`), with values 1, 2 or 3 for the three sets of each algorithm. ML-KEM public/private keys use `CKA_ENCAPSULATE` / `CKA_DECAPSULATE`; ML-DSA uses `CKA_VERIFY` / `CKA_SIGN`.

## Key custody and buffer handling

Generated private keys and KEM result objects default to private, sensitive and non-extractable. Encapsulation returns a public ciphertext and a secret-key **handle**, not shared-secret bytes. Decapsulation also returns a secret-key handle. The qualified result template is `CKO_SECRET_KEY`, `CKK_GENERIC_SECRET`, with a complete 32-byte secret. AES result templates and truncated KEM secrets are rejected by this profile.

A null ciphertext buffer queries its length without creating a secret object. An undersized buffer returns `CKR_BUFFER_TOO_SMALL`, updates the required length and does not create a key. Never treat handles as durable identities; use token serial plus `CKA_ID` to reopen persistent keys.

The gateway checks the mechanism allowlist, template protections, token state and audit lease on each call. A 3.2 function-table pointer grants no bypass. Audit records contain operation names, outcomes and mechanism IDs; they exclude messages, templates, signatures, PINs and secrets.

## Run and verify

Follow [lab 06](lab-pqc.html). `examples/pqc/p11.py` is a small native ctypes binding for the selected 3.2 subset. `examples/pqc/demo.py` runs all six parameter sets, exports only public keys and verifies results with an external OpenSSL invocation. The engine and verifier both use OpenSSL, so this proves cross-interface interoperability, not independence of the underlying primitive implementation.

ML-DSA examples use pure ML-DSA with an empty additional context. HashML-DSA, nonempty context, deterministic hedge variants, Java/SunPKCS11 PQC integration, Go application PQC signing/KEM, hybrid TLS and PQC certificate issuance remain unqualified. Go management key generation and inventory support both PQC algorithms; that does not establish a Go application signing/KEM binding.

## Negative verification matters

Require changed-message and changed-signature ML-DSA verification to fail. For ML-KEM, a changed ciphertext of the correct length can be accepted through **implicit rejection**, producing a different secret. Confirm that its HMAC challenge differs; do not expect every damaged ciphertext to return an error. Invalid lengths, wrong key handles and weakened secret templates must fail. In a real protocol, authentication and key confirmation determine whether the peer and established key are acceptable.

See [PQC evidence](pqc-verification.html) for the executed tests and remaining qualification boundaries.

## Probe PQC availability and use

`make probe` decodes ML-KEM/ML-DSA names even when bundled OpenSC displays hexadecimal identifiers. The console probe also shows existing key parameter sets. Audit mechanism IDs alone cannot identify those sets. See [Algorithm probe](probe.html) for exact evidence boundaries.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
