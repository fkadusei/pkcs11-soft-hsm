Blurb: Algorithms work only when mechanism, parameters, key attributes, and client encoding all agree.

## Discover instead of assuming

```sh
kubectl -n hsm-lab exec deployment/hsm-lab -c client -- \
  pkcs11-tool --module /opt/p11-kit-client.so --list-mechanisms
```

The response reflects the engine, gateway allowlist, and transport. The project includes a narrow, reviewed p11-kit RPC addition for the two AES wrapping mechanisms because upstream's supported-parameter table does not include them. Both server and client use the same pinned transport build.

## Qualified profiles

| Operation | Profile |
|---|---|
| RSA key generation | 2048, 3072, or 4096 bits; public exponent 65537 |
| PKCS#1 signatures | SHA-256 or SHA-384; raw RSA requires the correct DigestInfo encoding |
| RSA-PSS | SHA-256/MGF1-SHA256 or SHA-384/MGF1-SHA384; choose a compatible salt length |
| RSA-OAEP | Upstream SoftHSM 2.7.0 supports SHA-1/MGF1-SHA1, empty label only |
| ECDSA | P-256 or P-384; raw signature uses fixed-width `r || s` rather than ASN.1 DER |
| ECDH | `CKM_ECDH1_DERIVE`; explicit peer point, KDF, and result template |
| AES-GCM | AES-128/256; unique 96-bit nonce, authenticated context, 128-bit tag in the examples |
| AES wrapping | RFC 3394 / RFC 5649 with the default wrapping IV |
| Digest and HMAC | SHA-256 or SHA-384 |
| Stateful LMS/HSS and XMSS | Opt-in witnessed profile; fixed parameters and strict index authority; see [stateful signing](stateful-signatures.html) |
| ML-DSA | 44/65/87; pure signatures, empty additional context |
| ML-KEM | 512/768/1024; 3.2 encapsulation/decapsulation into protected 32-byte generic-secret objects |

Read [verification](verification.html) for the combinations actually exercised. An implementation row above is not a substitute for an independent result check.

## Encoding traps

RSA-PSS parameters are a native structure containing hash, MGF, and salt length. A tuple of integers is not automatically its byte encoding in every binding. PyKCS11 provides `RSA_PSS_Mechanism` for this purpose.

ECDSA returns raw fixed-width integers. Many verifier APIs expect ASN.1 DER. Convert the representation without changing the signed digest.

GCM authenticates additional data but does not encrypt it. The decrypting application must supply the same context. Reusing a nonce with the same AES key breaks the security of GCM; the examples generate a fresh nonce for every message.

## Policy changes during an operation

The gateway remembers the mechanism selected by each successful operation initialization. Later updates and final calls are checked against the current allowlist. An application cannot initialize an operation, wait for that mechanism to be revoked, then finish it without another policy decision.

## Post-quantum interface and policy

See [the PQC developer guide](pqc.html) for numerical mechanism IDs, parameter-set attributes, ciphertext buffers and key-confirmation behavior. Existing policy lists are preserved across upgrade. [Operators explicitly enable](pqc-operations.html) the four new mechanisms. HashML-DSA and protocol integrations remain unqualified.

## Named probe reports

Use `make probe` or **Algorithm probe** in the console to read classical/PQC mechanism names, key types and retained use. Engine ranges do not override the qualified gateway profile. [The probe guide](probe.html) explains buffer-query exclusion and historical ambiguity.
