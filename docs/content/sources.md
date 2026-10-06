Blurb: Primary references, pinned dependencies, and the difference between a standard, a provider, and a lab policy.

## Standards and provider sources

- [OASIS PKCS#11 specification](https://docs.oasis-open.org/pkcs11/pkcs11-spec/v3.1/os/pkcs11-spec-v3.1-os.html): the native token interface, functions, attributes, and mechanisms.
- [SoftHSM source](https://github.com/softhsm/SoftHSMv2/tree/2.7.0): engine semantics and the actual algorithm/parameter implementation.
- [p11-kit RPC source](https://github.com/p11-glue/p11-kit/tree/0.26.2): forwarding, serialization, and client/server module contexts.
- [p11-kit remoting manual](https://p11-glue.github.io/p11-glue/p11-kit/manual/remoting.html): the forwarding model and client module.
- [OpenSC examples](https://github.com/OpenSC/OpenSC/wiki/Using-pkcs11-tool-and-OpenSSL): independent command-line PKCS#11 integration.
- [age library](https://pkg.go.dev/filippo.io/age): maintained encrypted-file format and library used for backups.

Vendor roles, certificates, backup domains, quorum, and certified operating modes are product-specific. This project's management API and exercises are lab extensions; they are not additional universal PKCS#11 functions.

## Pinning and reproducibility

SoftHSM 2.7.0 and p11-kit 0.26.2 source archives are checksum-verified during image builds. The transport carries the narrow wrapping serializer patch described in the decisions page. Go dependencies use `go.mod`/`go.sum`; the console uses exact package versions and `package-lock.json`; documentation dependencies are pinned in `requirements-docs.txt`.

The container package manager supplies operating-system dependencies. Capture image IDs and runtime package versions with each qualification report rather than assuming a later package-manager build is byte-identical.

## Evidence is version-bound

A successful check describes the recorded engine, transport, client bindings, architecture, and deployment. Requalify after changing any component that owns protocol encoding, key policy, persistence, authentication, or recovery behavior.
