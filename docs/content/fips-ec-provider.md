Blurb: Verify provider-routed ECDSA and ECDH through PKCS#11, rehearse an engine upgrade and interpret bounded Level 1 readiness evidence.

<span class="status implemented">IMPLEMENTED AND TESTED · NATIVE EC PROVIDER BRIDGE</span>

**Level 1 readiness remains BLOCKED. Validation status is unvalidated.** This is a bounded integration step toward the [FIPS target](fips-readiness.html).

## What changed

The `provider-ec-v1` engine extension replaces legacy EC operation calls with `EVP_PKEY` key generation, signing, verification and derivation. Imports use `EVP_PKEY_fromdata` with named curves and provider key checks. The existing token encoding uses `EC_KEY` as a representation bridge. It still exposes key material to host memory and requires boundary assessment.

Provider properties come from OpenSSL configuration. The default lab uses OpenSSL's default provider. The disposable experiment selects the checksum-pinned 3.1.2 candidate FIPS provider and requires `fips=yes`. An unavailable provider or failed EVP operation returns failure without a legacy-operation retry. An ELF import check requires the patched engine to omit `ECDSA_do_sign`, `ECDSA_do_verify`, `ECDH_compute_key` and `EC_KEY_generate_key`.

The approved HSM profile stays disabled. `HSM_CRYPTO_PROFILE=fips140-3-l1` fails before storage access, including offline management entry points. The candidate's certificate reference establishes no product-wide validation claim. Read [OpenSSL's provider API guidance](https://docs.openssl.org/3.5/man7/fips_module/) alongside the exact candidate Security Policy.

## Developer verification

Run the [isolated build and private-cluster procedure](fips-readiness.html#run-the-provider-foundation). The v2 worker automatically loads `/opt/p11-kit-client.so`, connects through the private gateway socket, and exercises P-256 and P-384. It uses disposable tokens and synthetic PINs. The client independently verifies public results outside the candidate-provider process.

| Workflow | Required evidence |
| --- | --- |
| EC key generation | Expected-provider trace and sensitive, non-extractable private keys |
| Raw ECDSA | SHA-256/384/512 digests, fixed-width 64/96-byte `r || s`, independent verification |
| Hashed ECDSA | ECDSA-SHA256 and ECDSA-SHA384 single-part and multipart signing/verification |
| Output buffers | Length queries, undersized-buffer rejection and successful retry |
| Invalid signatures | Changed message, short signature and zero-valued components rejected |
| ECDH | Independently computed shared secret confirmed through HMAC with a protected derived key |
| Leading zero | A peer producing a leading-zero shared secret confirms full field-width padding |
| Invalid peer | An invalid curve point is rejected |
| Failure injection | Generate, import, sign, verify and derive failures reject on each curve, followed by successful signing after reset |

The raw digest-length cases test PKCS#11 compatibility. They do not qualify every digest/curve pairing as an approved service. Provider-failure injection is **simulated**, using an `LD_PRELOAD` shim present only in the readiness image. Metadata traces identify operation/provider names and rejection counts. The production HSM image contains no injection shim or control-file hook.

Read the safe receipt fields after qualification.

```sh
python3 - <<'PY'
import json
from pathlib import Path
r = json.loads(Path('outputs/fips-foundation.json').read_text())
assert r['qualification_verdict'] == 'PASS'
assert r['namespace_cleaned'] is True
assert r['profile'] == 'fips-l1-ec-provider-v2'
for name in ('native_ec', 'default_ec'):
    matrix = r[name]
    assert matrix['ok'] is True
    print(name, [c['curve'] for c in matrix['curves']])
    print(matrix['provider_trace'])
assert r['native_ec']['persisted_key_continuity'] is True
print(r['level1_readiness'], r['validation_status'])
PY
```

Expect both curves, successful `fips` traces in `native_ec`, successful `default` traces in `default_ec`, and `denied-*` counters for every injected mode. The qualifier validates required matrix fields, provider attribution, error results, continuity evidence, fingerprints and cleanup before accepting PASS. A missing matrix or successful fallback cannot satisfy the v2 contract.

## Operator upgrade rehearsal

The qualification image builds a checksum-pinned baseline engine with the existing object-reference patch and the original EC operations. That test-only engine creates persisted P-256/P-384 keys. The server stops, then the patched engine opens the same temporary store under the candidate provider. Public-key fingerprints must match, and the full signature/derivation matrix must succeed. It also generates fresh keys through the candidate provider. A separate fresh-store matrix covers the normal default provider.

This demonstrates compatibility for the recorded keys and attributes. Keep a recoverable platform backup and verify your selected keys during an actual upgrade using the [recovery guide](platform-recovery.html). Session and object handles must be rediscovered after restart. The server's authenticated status exposes `crypto_extensions: ["provider-ec-v1"]`, `crypto_profile: legacy` and `fips_validation: unvalidated`.

The readiness runner owns its temporary namespace, uses no working-lab volumes or credentials, and deletes that namespace before PASS. A failed run retains a FAIL receipt. Private-kubeconfig cluster cleanup remains the operator's final step. The baseline engine and failure shim ship only in the qualification image.

## Evidence and limits

The [local ARM64 v2 receipt](assets/fips-ec-provider.json) contains thirteen top-level checks, two native EC matrices, provider traces, persisted-key continuity, binary identities and selected source fingerprints. CI repeats the same contract on AMD64 with its own receipt. The [v1 foundation receipt](assets/fips-foundation.json) retains its original engine-bypass observation and twelve-check scope.

A generic low-level OpenSSL bypass diagnostic remains in the foundation probe. Its success is deliberately separate from the patched engine's EC trace. The following gates remain open in [issue #10](https://github.com/fkadusei/pkcs11-soft-hsm/issues/10).

- Review EC key import/export, representation and sensitive-parameter handling against the intended module boundary.
- Qualify remaining RSA, AES, digest, HMAC, RNG, key establishment and wrapping services with approved parameters and indicators.
- Assess management hashing/randomness, archive encryption, token-store protection and external TLS.
- Establish eligible operating environments, entropy, lifecycle procedures and laboratory-reviewed claims.
- Select a separate qualified PQC provider path. The 3.1.2 candidate does not supply the lab's ML-KEM/ML-DSA services.
