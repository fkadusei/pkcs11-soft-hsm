Blurb: Assess a FIPS 140-3 software-module target using explicit boundaries, approved services, certificate evidence and laboratory review.

<span class="status planned">PLANNED · CURRENT STATUS UNVALIDATED</span>

## Proposed target and current status

The initial engineering target is **FIPS 140-3 Level 1** for a defined software cryptographic module. This is a readiness proposal. The lab currently has no claimed CMVP certificate or demonstrated approved-mode deployment. Scope and implementation work are tracked in [issue #10](https://github.com/fkadusei/pkcs11-soft-hsm/issues/10).

NIST lists the OpenSSL FIPS Provider under certificate #4985 as a Level 1 software module, with a specified approved mode, operating conditions and caveats. An eligible provider integration is one candidate path to assess. The certificate and its Security Policy determine the permitted claims for that exact module and environment. [NIST certificate #4985](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4985).

Level 1 is a starting target, rather than a universal software ceiling. NIST also lists the Arista Crypto Module Lvl2 under certificate #5162 as a Level 2 software module. A Level 2 target for this project would need its own applicable-requirement assessment and accredited laboratory agreement. [NIST certificate #5162](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5162).

| Level or status | Project assessment |
| --- | --- |
| Current deployment | Unvalidated software lab with documented classical/PQC qualification |
| Level 1 | Proposed first software-module readiness target, subject to a defined boundary and validation path |
| Level 2 | Separate feasibility study, with exact operational-environment and applicable requirement evidence |
| Levels 3 and 4 | No target established for this architecture. Any proposal requires separate boundary, assurance and applicable physical-protection assessment with a laboratory |

FIPS 140-3 addresses cryptographic module specification, interfaces, roles/services/authentication, software/firmware security, operational environment, physical and non-invasive security, sensitive security parameter management, self-tests and lifecycle assurance. A security-level target needs all applicable requirements within the agreed boundary. [FIPS 140-3](https://csrc.nist.gov/pubs/fips/140-3/final).

## Choose the validation boundary

Two paths require different claims and evidence.

- **Incorporate a validated module.** Identify the certificate, exact provider binary/version, Security Policy, approved services, operating environment and entropy caveats. Demonstrate that covered application services route through the eligible module as required by that policy.
- **Validate our cryptographic module.** Agree the HSM assembly's module boundary with an accredited Cryptographic and Security Testing Laboratory. Prepare algorithm/module evidence, security policy and the CMVP submission appropriate to that boundary.

NIST's CMVP FAQ describes how to verify a product that incorporates a validated module, and the version/environment evidence needed. Formal module testing uses accredited laboratories. The selected path must also define the cryptography performed outside the chosen provider boundary. [NIST CMVP FAQ](https://csrc.nist.gov/projects/cryptographic-module-validation-program/faqs).

## Repository gaps to assess

| Area | Current evidence and required work |
| --- | --- |
| Engine and build | The Dockerfile builds the pinned SoftHSM/OpenSSL profile with ML-KEM and ML-DSA enabled. It does not establish an eligible FIPS provider deployment. Select and reproduce exact provider/library/build configurations |
| Native crypto routing | Audit the pinned engine's call paths for provider-aware APIs and any legacy or low-level operations. Prove coverage for each claimed service |
| Management and recovery | Inventory Go hashing/randomness, TLS, token-store protection and age-based archive encryption. Determine which implementations and services fall within the claim, and assess eligible replacements where required |
| Approved services | Review key sizes, mechanisms, RSA/OAEP parameters, GCM IV handling, key establishment/derivation, wrapping and sensitive-parameter lifecycle against the selected module policy |
| Startup and failures | Demonstrate required integrity/known-answer/conditional tests, approved-mode indicators, error states and denial of unavailable or non-approved services |
| PQC | Map ML-KEM and ML-DSA to the selected certificate's exact approved services and implementation versions. Their FIPS algorithm standard names alone do not establish module validation |
| Deployment | Identify architecture, OS, CPU, container/host assumptions and entropy conditions. Record laboratory-tested or otherwise eligible environments according to current guidance |
| Lifecycle | Define vulnerability/update handling, reproducible artifacts, change control and certificate-status monitoring |

OpenSSL's FIPS guidance requires an eligible validated provider version and approved configuration, addresses API paths that bypass providers, and describes property queries and service indicators. Configuration must be verified against the selected certificate and Security Policy. [OpenSSL FIPS module guidance](https://docs.openssl.org/3.5/man7/fips_module/).

## Developer and operator acceptance

The readiness implementation must provide a reproducible inventory of component versions, crypto call paths, provider selection, services and operational environments. Positive tests must prove eligible execution through the normal PKCS#11 and management entry points. Negative tests must exercise provider absence, integrity/self-test failure, disallowed parameters, unavailable algorithms and alternate API paths.

Operators need installation, startup verification, mode inspection, backup/recovery, upgrade and incident procedures for the selected boundary. Validation evidence must identify its source/image/module versions and retain limitations, certificate caveats and laboratory decisions.

The [coverage matrix](coverage.html), [verification register](verification.html) and [roadmap](roadmap.html#tracked-feature-backlog) should use the current evidence state. A module-specific certificate supports the scope recorded on that certificate. Product-wide statements require corresponding coverage of the product's cryptographic services.

Primary sources were checked on **2026-11-15**. Recheck certificate status, current CMVP guidance and the chosen module's Security Policy before selecting a deployment. Formal laboratory engagement, fees and a validation campaign require a separate project decision.
