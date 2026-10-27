# Third-party components

Cryptographic primitives remain in established upstream libraries. The project does not implement RSA, elliptic-curve arithmetic, AES, hashes, or the age encryption format.

| Component | Source/version | License and use |
|---|---|---|
| SoftHSM | PQC revision `9ad87341`, checksum in `deploy/versions.env` | BSD license retained; built with local read-only `file-object-ref-v1` metadata extension (`scripts/patch_softhsm_object_ref.py`), installed into HSM image |
| OpenSSL | Debian trixie package | Apache 2.0; backend and independent command-line checks |
| p11-kit | Development revision `b4e0b5ac`, checksum in `deploy/versions.env` | BSD licenses retained; narrow AES wrapping/PQC serializer compatibility patch |
| PKCS#11 header | SoftHSM 2.7.0 upstream `pkcs11.h` | Unlimited copy/distribution exception retained in `gateway/pkcs11.h` |
| Go PKCS#11 wrapper | Version in `go.mod` | BSD license; application/management bindings |
| SQLite Go driver | Version in `go.mod` | MIT; SQLite persistence |
| age | Version in `go.mod` | BSD-3-Clause; backup encryption |
| React, Vite, TypeScript | Exact versions in `web/package.json` and lockfile | Upstream licenses retained in installed package metadata |
| Python Markdown/Pygments | `requirements-docs.txt` | BSD licenses; offline documentation generation |
| PyKCS11, cryptography, asn1crypto | Debian client-image packages | Upstream package licenses; examples and independent checks |

Source archive checksums are verified during builds. Debian packages and their license files remain in the images. Reevaluate the wrapping compatibility patch when upgrading p11-kit. Do not remove upstream license notices from redistributed native headers or source-derived binaries.
