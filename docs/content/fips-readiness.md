Blurb: Assess a FIPS 140-3 software-module target using explicit boundaries, approved services, certificate evidence and laboratory review.

<span class="status implemented">IMPLEMENTED AND TESTED · PROVIDER FOUNDATION AND NATIVE EC</span>

**HSM Level 1 readiness is BLOCKED. Current validation status is unvalidated.**

## Proposed target and current status

The initial engineering target is **FIPS 140-3 Level 1** for a defined software cryptographic module. The provider foundation and native EC port now have implementation and bounded evidence. Remaining work includes the HSM crypto-routing boundary, service qualification, operational environment and laboratory decisions. Scope and implementation work are tracked in [issue #10](https://github.com/fkadusei/pkcs11-soft-hsm/issues/10).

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
| Native crypto routing | EC key generation, ECDSA and ECDH use the provider-aware bridge with bounded P-256/P-384 evidence. Assess the representation bridge and every other claimed service |
| Audit witness | The opt-in witnessed-audit profile adds Go SHA-256 journal links, nonce generation, Ed25519 checkpoint signatures and a separate TLS service. The external journal collector also uses Go TLS and checkpoint verification. The dedicated scanner listener adds Go TLS/mTLS and hashed machine-credential authority outside the assessed provider path. These are additional unassessed cryptographic paths and establish no FIPS validation claim |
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


## Run the provider foundation

The experiment builds the checksum-pinned **OpenSSL FIPS Provider 3.1.2** identified by the candidate certificate reference. It runs synthetic provider operations in a separate container, checks removal of the engine's legacy EC operation imports and runs socket-gateway EC workflows, and tests the server's early profile-admission gate. The candidate certificate remains a reference pending an eligible installation and operating-environment assessment.

Prerequisites are Docker, kind, kubectl and a healthy disposable Kubernetes target. Namespace deletion requires working API discovery. Run from the checkout, select your actual context explicitly, and load the image into that context's cluster.

```sh
. deploy/versions.env
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" \
  --target hsm -t hsm-lab/server:fips-foundation .
docker build --build-arg HSM_SOURCE_IMAGE=hsm-lab/server:fips-foundation \
  -f Dockerfile.fips-readiness -t hsm-lab/fips-readiness:local .
FIPS_PRIVATE=$(mktemp -d)
FIPS_CLUSTER=hsm-fips-foundation-$(date +%s)
kind create cluster --name "$FIPS_CLUSTER" \
  --kubeconfig "$FIPS_PRIVATE/kubeconfig" --wait 120s
kind load docker-image hsm-lab/fips-readiness:local --name "$FIPS_CLUSTER"
KUBECONFIG="$FIPS_PRIVATE/kubeconfig" \
  python3 scripts/qualify_fips.py --context "kind-$FIPS_CLUSTER"
kind delete cluster --name "$FIPS_CLUSTER" --kubeconfig "$FIPS_PRIVATE/kubeconfig"
rm -f "$FIPS_PRIVATE/kubeconfig"
rmdir "$FIPS_PRIVATE"
```

The build and private-kubeconfig cluster flow were executed locally. The temporary kubeconfig isolates cluster creation/deletion from the normal command context. Finish cleanup only for the cluster successfully created by this flow. The qualification command creates and deletes its own `hsm-fips-foundation-*` namespace. Its pod runs as a non-root user with a read-only root filesystem, no service-account token and a memory-backed scratch volume. The experiment uses synthetic keys. The working lab's stores and saved credentials are outside its inputs.

The current v2 experiment also tests the default provider and candidate-provider EC matrix, including keys persisted by a pre-port baseline engine. The new [EC receipt and interpretation](fips-ec-provider.html) are separate from the frozen twelve-check v1 foundation receipt.

Expected output includes `PASS provider foundation`, `Level 1 readiness BLOCKED`, and `Validation status unvalidated`. The receipt is `outputs/fips-foundation.json`. Exit zero means the foundation acceptance checks and cleanup passed. Missing evidence, unexpected results or failed cleanup produce a FAIL receipt and a nonzero exit. CI repeats the experiment separately and uploads its own commit-specific receipt.

## Foundation evidence and blockers

The [local receipt](assets/fips-foundation.json) records twelve passing acceptance checks on Linux ARM64, a provider-source checksum, image and binary identities, selected repository source fingerprints and successful namespace cleanup. The recorded operating-environment eligibility remains **unassessed**.

| Check | Observed result |
| --- | --- |
| Provider selection, self-tests and SHA-256 known answer | Expected provider/version and digest result |
| Provider RNG and RSA-PSS/SHA-256 | Operations use the candidate provider |
| Signature verification outside the candidate provider | Valid synthetic signature accepted and changed message rejected |
| MD5, ChaCha20-Poly1305 and candidate-uncovered PQC fetches | Fetches with `fips=yes` rejected |
| Missing provider, changed module MAC and changed provider binary | Rejected during provider loading before primitive tests. A pristine provider copy first succeeds from the same temporary path |
| Self-test callback failure | Simulated failure rejected during provider loading |
| Server, worker, backup, restore and recovery admission | Explicit `fips140-3-l1` requests rejected before data-store writes |
| Unknown crypto profile | Rejected before data-store writes |

The historical foundation engine imported `ECDSA_do_sign`, `ECDSA_do_verify` and `ECDH_compute_key`. The current engine replaces those operations and `EC_KEY_generate_key` with EVP provider APIs. See [native EC qualification](fips-ec-provider.html) for the new versioned receipt. The synthetic probe demonstrates that low-level ECDSA still signs and verifies with FIPS properties enabled in both OpenSSL contexts, while the MD5 provider fetch is denied. This generic-library demonstration remains evidence of why future low-level crypto paths must be excluded. It does not describe the patched engine's observed EC operation route. OpenSSL's guidance requires provider-aware crypto paths for the FIPS module. [OpenSSL API guidance](https://docs.openssl.org/3.5/man7/fips_module/).

RSA in the pinned engine uses EVP operation APIs, but its complete parameter/key-construction paths and other services still require assessment. The provider-only RSA experiment establishes the scope in its receipt. The EC receipt covers the declared PKCS#11 workflows. RSA and the remaining PKCS#11 services still need provider-specific qualification.

An initial local run passed its twelve functional checks but failed namespace cleanup because the shared cluster had stale `custom.metrics.k8s.io` and `external.metrics.k8s.io` discovery. That FAIL receipt is retained under `outputs/fips-foundation-cleanup-fail.json`. The empty test namespace was removed after checking its deletion conditions. The passing receipt above comes from a fresh disposable cluster. Resolve cluster discovery problems before retrying qualification.

## Profile admission and status

The server accepts an empty `HSM_CRYPTO_PROFILE` or `legacy` for the current lab profile. An explicit `fips140-3-l1` value returns `FIPS_PROFILE_NOT_QUALIFIED` before any store access. Unknown values return `UNSUPPORTED_CRYPTO_PROFILE`. This gate also covers worker and offline recovery/archive entry points.

The updated server's authenticated `GET /api/v1/status` includes `crypto_profile: legacy` and `fips_validation: unvalidated`. `crypto_extensions` includes `provider-ec-v1` on the updated build. These fields describe the server's integration and current claim status. They complement the separate foundation evidence.

## Next Level 1 implementation gates

1. Review the EC representation bridge and extend approved-service qualification beyond the bounded [native EC matrix](fips-ec-provider.html).
2. Qualify each selected native service and enforce its approved parameters and indicators. Assess the candidate's missing ML-KEM/ML-DSA service coverage explicitly.
3. Define the management, storage, backup and TLS boundaries, including the Go and age implementations.
4. Establish operating-environment and entropy eligibility, installation procedures and self-test/error contracts against the selected Security Policy.
5. Review the intended module boundary and claims with an accredited laboratory before enabling an approved profile.


## Stateful-release runtime packaging regression

The experimental readiness image reuses the production engine and must include its runtime dependencies even when optional algorithms are inactive. The LMS/XMSS release added the pinned Botan adapter dependency. The auxiliary image now carries that adapter, Botan runtime and license; its existing native EC/provider qualification remains unchanged.

The [first CI receipt](assets/stateful-ci-readiness-failure.json) retained the failed native engine load, and [dependency inspection](assets/stateful-readiness-packaging.json) identified the omitted library. The [corrected disposable-Kubernetes receipt](assets/stateful-readiness-regression.json) passed the provider/native-EC experiment with owned-cluster cleanup. Approved mode remains blocked and validation status remains **unvalidated**. Shipping a library or passing an experiment does not expand an approved cryptographic boundary.
