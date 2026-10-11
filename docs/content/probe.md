Blurb: Inspect live capabilities, visible key types and successful algorithm use without confusing discovery with execution.

## Three different evidence sources

| Section | Source | Interpretation |
|---|---|---|
| Supported algorithms | Live `C_GetMechanismList` / `C_GetMechanismInfo` through the policy gateway | Mechanisms currently advertised and allowed for each initialized token |
| Existing key types | Token-object metadata | Key algorithm, object class, available size/curve and PQC parameter set; scope determines which objects are visible |
| Algorithms actually used | All retained management-store audit history | Confirmed successful single/final operations, with ambiguous historical calls, queries and unsuccessful outcomes kept separate |

The report names RSA, EC/ECDSA/ECDH, AES, SHA-256/384, HMAC, ML-KEM and ML-DSA mechanisms. Unknown identifiers retain their numeric hexadecimal values and an **Unknown** label. A catalog entry alone does not establish availability or qualification.

## Probe from the host

From the project directory:

```sh
make probe
```

Expected: a readable report with the selected Kubernetes context, engine, live per-token mechanisms, visible key-object counts and retained usage evidence. The script uses `.lab/kube-context` and calls the same management API as the console. It does not depend on the laptop's port-forward connection, create keys, sign messages, change policy or reset a token.

For machine-readable output:

```sh
./scripts/probe-local.sh --json > outputs/algorithm-probe.json
```

`make probe` prints Make's command line, so use the script directly when redirecting JSON. Both modes include readable PQC names. The local wrappers use the existing in-container bootstrap management credential through `hsmctl`; they require trusted Kubernetes access. They never print that credential.

## Inspect private and secret key metadata

The default probe has **no token login**. It sees public token key objects and explicitly reports that private/secret objects were not inspected. An empty public inventory does not establish that the token has no keys. Session objects are excluded.

An operator or security role can inspect a chosen token with its normal-user PIN. For an interactive host command:

```sh
./scripts/probe-local.sh --token TOKEN_SERIAL
```

Expected: one hidden PIN prompt, then the report. The chosen token's scope becomes `authenticated token objects; private and secret key metadata included`. Other tokens remain public-only. Incorrect PINs count toward persistent lockout; avoid repeated retries.

For scripted use, create a temporary private PIN file:

```sh
umask 077
python3 - <<'PY'
import getpass
from pathlib import Path
Path('/tmp/hsm-probe-user.pin').write_text(getpass.getpass('Token normal-user PIN: '))
PY
./scripts/probe-local.sh --token TOKEN_SERIAL \
  --pin-file /tmp/hsm-probe-user.pin --json > outputs/algorithm-probe.json
rm -f /tmp/hsm-probe-user.pin
```

The file must have no group/other permissions. The request body travels through stdin to the CLI; the PIN never appears in process arguments. Reports contain metadata, not key values, private seeds, plaintext or PINs. A public/private pair has two objects; counts are object counts, not logical key-pair counts. Generic-secret keys are labelled **Generic secret**, because their type does not prove that an application used HMAC or any particular KDF.

## Use the console

Open **Algorithm probe** in the console sidebar. It provides:

1. Named live mechanisms with operation flags and documented profiles.
2. A token filter and current inventory-scope labels.
3. Key types by class, available bits/curve and ML-KEM/ML-DSA parameter set.
4. Usage by token, mechanism and function, including confirmed executions, historical unclassified successes, buffer queries, denied calls, failures and unresolved outcomes.
5. A JSON download and snapshot timestamp.

Select a token and expand **Inspect private and secret key metadata** to enter its user PIN. Auditor accounts see the public report and usage evidence; they have no authenticated inventory form. PIN inputs are cleared after submission. Refresh reads a new public snapshot and requires another explicit PIN submission to inspect private/secret metadata again. A failed refresh displays an error and labels any retained snapshot as previous evidence.

## Understand usage counts

`C_Sign` and `C_EncapsulateKey` can succeed when the caller only asks for the output length. New gateway completion records distinguish an actual successful operation from a null-output length query. Queries are shown separately and contribute **zero executions**. An undersized-buffer error contributes to unsuccessful calls.

The additive audit migration leaves historical execution fields unknown. Successful legacy key generation, derivation, unwrapping, decapsulation and verification have no buffer-query form and can be inferred as completed operations; their inferred count is disclosed. Older successful signing, encryption, digest, wrapping and encapsulation calls remain **historical unclassified** until new execution evidence exists. These records are preserved, not rewritten.

The usage aggregate covers all retained audit records through the stated audit ID. It is independent of the latest-250-record audit inspection endpoint. Initialization, discovery, login and management reads do not count as algorithm use. No matching records means no matching evidence in retained history, not proof that an algorithm was never used.

Counts represent successful single/final calls, not unique application transactions, signed documents or sessions. Denied, failed and unresolved outcomes are separate. An unresolved outcome can include a side effect without durable acknowledgement. The report does not infer a key ID, RSA size, EC curve or PQC parameter set from an audit mechanism number: those parameters are not recorded in audit.

## Capability ranges and report boundaries

Engine-reported ranges can exceed the gateway's accepted templates. For example, RSA discovery can report 512–16384 while generation is restricted to 2048/3072/4096; EC discovery can report curves outside the qualified P-256/P-384 profile. PQC engine ranges can refer to encoded key bytes rather than security-bit counts. Use the [mechanism guide](mechanisms.html) and [PQC guide](pqc.html) for qualified parameters.

The probe covers application PKCS#11 mechanisms, not backup encryption, token-store encryption, management hashing, TLS protocols or cryptography performed outside the gateway. Random generation has no algorithm mechanism ID in the audit model and is excluded from this mechanism-use summary. Retired keys/tokens can still appear in retained usage history.

Each component is a point-in-time observation; policy, token or key changes during a probe can cause it to fail. Gateway/policy/audit outages produce errors rather than fabricated empty reports. Probe workers have bounded timeouts; latency/session-limit exercises may cause discovery to fail. Inspect `make status`, `make diagnose` and `make audit` before retrying. Probing records discovery/read audit entries and briefly opens isolated read sessions; it does not exercise advertised algorithms.

## API and individual CLI credentials

| Endpoint | Permission | Purpose |
|---|---|---|
| `GET /api/v1/probe` | Read, including auditor | Public discovery and retained usage |
| `POST /api/v1/probe` | Operate, plus token user PIN | Same report with authenticated metadata for `{ "token": "SERIAL", "pin": "USER_PIN" }` |

```sh
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file /private/path/auditor.key probe
```

The CLI emits named JSON. Operators can use `hsmctl request POST /api/v1/probe PRIVATE_JSON_FILE`, or pass a private request through stdin with `-`. Delete PIN-bearing request files after use. The schema is in [OpenAPI](assets/openapi.json).

## Verify the probe

Source checks include catalog names and unknown IDs, audit migration/idempotence, history beyond 250 records, query exclusion, outcome separation, role denial and stdin-only PIN handling. The live qualification script uses disposable classical/PQC keys and validates named discovery, public versus authenticated inventory, real execution versus query counters, policy-denied mechanisms and auditor access.

```sh
make check
./scripts/qualify-probe-k8s.sh
```

The live test requires exclusive lab access while it briefly changes policy and resets its changes. It creates and retires disposable test key objects; it does not perform backup activation or reset existing tokens. Read [verification](verification.html) for executed results and limitations.

## Independent external API client

`make external-probe` builds a separate standard-library-only host binary. It consumes this API directly, without Kubernetes, PKCS#11, SQLite or server-module dependencies. See [Standalone external probe](external-probe.html) for private credential input, JSON exports, TLS trust, authenticated inventory and verification. This complements the in-cluster `make probe` wrapper; both preserve the same evidence boundaries.
