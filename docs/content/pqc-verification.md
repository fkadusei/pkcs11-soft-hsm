Blurb: Reproduce the PQC checks and distinguish implemented paths from executed evidence.

## Qualification command

```sh
make qualify-pqc
```

The script runs `tests/qualify_pqc.py` through the Linux client sidecar and writes `outputs/pqc-qualification.json`. It reads the management credential through stdin without printing it. A successful run reports four acceptance groups. Use a disposable isolated namespace for qualification:

```sh
HSM_NAMESPACE=hsm-pqc-qualification ./scripts/qualify-pqc-k8s.sh
```

The namespace must already contain the same manifests and candidate images. This is a maintenance test: it changes policy temporarily, exercises an audit outage, restores a snapshot and restarts the gateway.

## Checks in the harness

| Group | Verification |
|---|---|
| Algorithm interoperability | All three ML-DSA and three ML-KEM sets; output sizes; external OpenSSL verification and encapsulation; modified-message/signature rejection; changed-ciphertext key-confirmation mismatch |
| Boundary behavior | Native 3.2 table; length queries and undersized buffers; invalid key handles; malformed parameters and templates; denied extractability/sensitivity weakening; filtered mechanism discovery and live policy denial |
| Audit and outages | Completed and denied KEM records; no PINs in returned metadata; audit outage fails closed |
| Persistent recovery | Go management generation and inventory for all six sets; encrypted backup; corrupt archive rejection without replacement; restored IDs and attributes; working post-restore signatures/KEM; gateway restart; cleanup |

The classical regression suite remains `make qualify`. It exercises OpenSC, Python, Go, Java, CSR, encryption, wrapping, policy, lockout and native ABI workflows.

## Current evidence

All four PQC groups passed on Linux ARM64 in the isolated `hsm-pqc-qualification` namespace. The run exercised all six parameter sets, boundary rejection and fail-closed audit behavior, and restored the same persistent keys before gateway restart. The report is recorded in the [evidence register](assets/qualification.json). The engine revision is 9ad87341 and transport revision b4e0b5ac; the tested OpenSSL build is 3.5.7. The exact documented `sign`, `kem` and `all` commands also passed against disposable state.

## Remaining boundaries

Only Linux ARM64 execution is qualified locally. CI provides separate AMD64 evidence when run; source/build checks alone do not qualify runtime behavior. Pure ML-DSA with empty context is the documented signature profile. Nonempty context, HashML-DSA, deterministic hedge selection, Java PQC providers, Go application PQC bindings, hybrid protocols and PQC certificate issuance need additional qualification.

OpenSSL is also the engine's cryptographic backend. External CLI verification tests representation and cross-interface results, not an independently implemented primitive or NIST conformance validation. Software custody, entropy, audit durability and trusted-host limitations are unchanged. Quorum and replicated failover remain planned.

## Working-lab upgrade and browser checks

The `hsm-lab` deployment retained its PVC and original restrictions, then explicitly enabled mechanisms 15/23/28/29 through the management API. A pre-upgrade RSA key signed successfully after upgrade and after forward restoration of an original 2.7.0 encrypted archive. All six PQC sets passed live operations afterward.

Browser checks covered the deployed guides, mechanism search and keyboard navigation, responsive layout and theme persistence. The console generated ML-DSA-65 and ML-KEM-768 keys and read their real metadata using a temporary loopback adapter restricted to one disposable token. It retained server-side management authorization while keeping its credential out of browser tooling. Parameter selectors, form reset and cleared PIN inputs passed. The adapter and generated disposable keys were cleaned up. These checks do not qualify unrelated console workflows or additional PQC language providers.
