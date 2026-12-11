Blurb: Primary references, pinned dependencies, and the difference between a standard, a provider, and a lab policy.

## Standards and provider sources

- [OASIS PKCS#11 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html): the native token interface, functions, attributes, and mechanisms.
- [SoftHSM source](https://github.com/softhsm/SoftHSMv2/tree/9ad87341c94ffdf1364ecf27b715475e0d80b0dd): engine semantics and the actual algorithm/parameter implementation.
- [Pinned p11-kit RPC source](https://github.com/p11-glue/p11-kit/tree/b4e0b5ac1c3f47932ce5c00bd7f55b6d5c3eb4e2): forwarding, serialization, and client/server module contexts.
- [p11-kit remoting manual](https://p11-glue.github.io/p11-glue/p11-kit/manual/remoting.html): the forwarding model and client module.
- [OpenSC examples](https://github.com/OpenSC/OpenSC/wiki/Using-pkcs11-tool-and-OpenSSL): independent command-line PKCS#11 integration.
- [age library](https://pkg.go.dev/filippo.io/age): maintained encrypted-file format and library used for backups.

Vendor roles, certificates, backup domains, quorum, and certified operating modes are product-specific. This project's management API and exercises are lab extensions; they are not additional universal PKCS#11 functions.

## Pinning and reproducibility

SoftHSM revision 9ad87341, p11-kit revision b4e0b5ac and pkcs11-json submodule f93d8722 source archives are checksum-verified during image builds. The transport carries the narrow wrapping serializer patch described in the decisions page. Go dependencies use `go.mod`/`go.sum`; the console uses exact package versions and `package-lock.json`; documentation dependencies are pinned in `requirements-docs.txt`.

The container package manager supplies operating-system dependencies. Capture image IDs and runtime package versions with each qualification report rather than assuming a later package-manager build is byte-identical.

## Evidence is version-bound

A successful check describes the recorded engine, transport, client bindings, architecture, and deployment. Requalify after changing any component that owns protocol encoding, key policy, persistence, authentication, or recovery behavior.

## PQC primary sources

- [OpenSSL ML-KEM](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/): supported parameter sets and encapsulation behavior.
- [OpenSSL ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/): pure signatures and context parameters.
- [PKCS#11 3.2 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.2/pkcs11-spec-v3.2.html): native KEM functions and parameter-set attributes.
- [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final): standardized ML-KEM and ML-DSA algorithms. Using them does not certify the simulator.


## Local backend metadata extension

The pinned SoftHSM source is built with `scripts/patch_softhsm_object_ref.py`, providing `file-object-ref-v1`, a read-only vendor attribute for persistent file-object references. This is not `CKA_UNIQUE_ID`, changes no cryptographic primitive or token-store format, and is advertised separately in `/api/v1/status`. See [P2 binding and limits](key-permissions.html#implementation-and-remaining-qualification).

## Stateful signature dependencies

The optional [LMS/XMSS profile](stateful-signatures.html) uses [Botan 3.14.1](https://botan.randombit.net/releases/) with a checksum-pinned source release and a narrow private adapter. The backend patch enforces the declared parameters and key protections; it does not implement hash-based primitives. `deploy/versions.env` and the Dockerfile record exact source hashes. The production image includes Botan's BSD license.

Independent public-result checks use verification-only builds of [Cisco hash-sigs at 77688282](https://github.com/cisco/hash-sigs/tree/77688282cbfc0070f5355efeae8d2ea2f57b9168) and [the RFC XMSS reference at 171ccbd2](https://github.com/XMSS/xmss-reference/tree/171ccbd26f098542a67eb5d2b128281c80bd71a6). Their source hashes and licenses are retained; they are not production signers. [RFC 10033](https://www.rfc-editor.org/rfc/rfc10033.html) informs the state/recovery limitations. Implementing these parameters does not establish NIST SP 800-208 protected-module assurances or FIPS validation.
