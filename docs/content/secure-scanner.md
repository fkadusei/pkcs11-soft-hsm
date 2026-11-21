Blurb: Connect external scanners through an opt-in mTLS API with certificate-bound read scopes, finite credentials, limits and witnessed audit.

<span class="status implemented">IMPLEMENTED AND TESTED · BOUNDED mTLS SCANNER PROFILE</span>

## Supported contract

The separate scanner listener requires TLS 1.3, a client certificate trusted by its configured CA, and a dedicated scanner credential bound to that exact leaf certificate's SHA-256 digest. It supports **unpartitioned witnessed-audit stores**. The default deployment keeps its existing loopback management console and native Unix socket. Installing this release does not configure a listener, enroll the working store, provision certificates or issue machine access.

| Route | Required scope | Result |
| --- | --- | --- |
| `GET /api/v1/probe` | `probe.read` | Live allowed mechanisms, visible public token key metadata and retained algorithm-use evidence, including readable ML-KEM/ML-DSA names |
| `GET /api/v1/status` | `status.read` | Reduced engine, gateway and assurance status |
| `GET /api/v1/audit/integrity` | `audit.integrity.read` | Witnessed integrity observation and its sequence boundary |

The [scanner OpenAPI](assets/scanner-openapi.json) describes only this surface. Scanner keys cannot authenticate to the management API or console. Human management credentials are rejected by the scanner listener. Requests for administration, journal exports, private/PIN inventory, crypto operations, browser sessions, bodies or query parameters are denied. Cookie and Origin inputs are rejected. Host and forwarded identity headers do not confer authority. A TLS connection handles one HTTP/1.1 request; HTTP/2 and keep-alive are disabled in this bounded profile.

A probe shows public token objects only. Private and secret key types may therefore be absent from inventory. Usage covers retained PKCS#11 evidence with its existing execution/query/uncertainty labels; it does not describe all cryptography performed elsewhere in the product. See [probe scope](probe.html).

## Operator prerequisites and TLS configuration

Use disposable storage first. Complete [witness setup](witnessed-audit.html) and, for an existing store, explicit [enrollment/recovery preparation](audit-adoption.html). The scanner listener refuses local-audit and partition modes. Keep independent [event-body retention](audit-retention.html) healthy when using witnessed stores.

The operator supplies a current server certificate with the intended DNS/IP names, its private key, and the trusted client CA bundle. Clients separately receive the trusted server CA and their own client certificate/private key. Use clientAuth certificates for machines and serverAuth certificates for the listener. Keep CA signing keys outside the HSM deployment and scanner machines. Only the public client CA belongs on the service. Keep TLS keys and the scanner JSON configuration private (`0600`) and readable by the service owner.

The checked-in `deploy/scanner-config.example.json` defaults to `127.0.0.1:8444`, remote binding disabled, 30 requests/minute/identity, 120 transport admissions/minute and two concurrent metadata requests. Copy and review that template with real absolute certificate paths. Supply its path through `HSM_SCANNER_CONFIG` alongside the original `HSM_AUDIT_WITNESS_CONFIG`. A container init step may copy read-only mounted configuration into a private service-owned directory, as the rehearsal demonstrates.

For an explicitly approved non-loopback deployment, select a literal listen IP such as `0.0.0.0:8444` and set `allow_remote: true`. Publish only the scanner TLS port through the intended firewall/network controls. Keep the management HTTP listener and native socket under their existing private access rules. Merely adding a Service/Ingress or forwarding the management HTTP port is not scanner qualification. The local rehearsal tests a separate pod and TLS endpoint; intended-environment DNS, routing, firewall and independent administration still need acceptance.

Certificates, client CA trust and budgets are loaded at startup. Use a controlled restart to change those files or limits; existing connections close. Machine credential rotation/revocation takes effect per request without restarting the listener. Leaf certificate validity and credential authority are checked before collection and before release. This profile uses an explicit leaf binding and identity revocation, with CA/CRL automation and federation outside its current scope.

## Lab certificate example

For a **disposable rehearsal only**, create a private issuer directory and generate short-lived certificates with OpenSSL. The qualifier performs these steps automatically with synthetic keys. Production deployments should use their approved PKI.

```sh
umask 077
mkdir -p -m 700 "$SCANNER_PKI"
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$SCANNER_PKI/ca.key" -out "$SCANNER_PKI/ca.pem" \
  -days 2 -subj /CN=scanner-lab-ca \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,keyCertSign,cRLSign \
  -addext subjectKeyIdentifier=hash
openssl req -new -newkey rsa:2048 -nodes \
  -keyout "$SCANNER_PKI/client.key" -out "$SCANNER_PKI/client.csr" \
  -subj /CN=scanner-lab-client
printf 'basicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' \
  > "$SCANNER_PKI/client.ext"
openssl x509 -req -in "$SCANNER_PKI/client.csr" \
  -CA "$SCANNER_PKI/ca.pem" -CAkey "$SCANNER_PKI/ca.key" -CAcreateserial \
  -out "$SCANNER_PKI/client.crt" -days 1 -extfile "$SCANNER_PKI/client.ext"
```

Create a separate server key/CSR and sign it with `serverAuth` and the actual DNS/IP subjectAltName extension. The runnable qualifier uses `DNS:scanner,IP:127.0.0.1`. Do not reuse a client key as the server key, distribute a CA private key, or install a fixture CA in system-wide trust. Trust files are explicit inputs to the scanner client.

## Onboard one scanner securely

Build `make cli external-probe`. An authorized human administrator uses the existing private management channel and their individual administrator credential:

```sh
bin/hsmctl --url "$HSM_MANAGEMENT_URL" --token-file "$ADMIN_CREDENTIAL_FILE" \
  scanner onboard --name pqc-scanner \
  --certificate-file "$SCANNER_CLIENT_CERT" \
  --scopes probe.read,status.read,audit.integrity.read --ttl 24h \
  --output "$SCANNER_CREDENTIAL_FILE"
```

The CLI derives the fingerprint from the public leaf certificate, requests pending access, saves the one-time credential with mode `0600` and a separate activation ticket, then activates it. Pending access cannot scan. Issuance does not invalidate an already active generation. The API stores credential hashes, never recoverable plaintext. Save client keys and machine credentials outside the checkout through approved secret custody. Deliver them only to the intended scanner owner; the product does not send credentials to third parties.

Expected: a named immutable machine ID, explicit read scopes, a finite credential expiry and the bound certificate fingerprint. Credential lifetime is one second through 30 days, default 24 hours. Certificate validity is a separate constraint and can end earlier. At most 64 named machine identities, including revocation tombstones, are retained in this profile.

Verify the saved generation through the authorized management channel:

```sh
bin/hsmctl --url "$HSM_MANAGEMENT_URL" --token-file "$ADMIN_CREDENTIAL_FILE" scanner list
```

Management metadata contains no credential hashes, pending secrets or private certificate keys. Administrator-only `GET /api/v1/scanners/runtime` reports enabled state, active connection/request counts, rejection counters and configured limits. If activation is interrupted, preserve the private credential/ticket and inspect the outcome before resuming:

```sh
bin/hsmctl --url "$HSM_MANAGEMENT_URL" --token-file "$ADMIN_CREDENTIAL_FILE" \
  scanner activate --name pqc-scanner --output "$SCANNER_CREDENTIAL_FILE"
```

Activation is idempotent only for the same current, unrevoked, unexpired generation. Partial files, expired tickets and superseded issues require administrator review and a new private output. Existing files are never overwritten. If issuance succeeded but its audited response was withheld, inspect the named identity and use an explicit rotation issue to replace the pending state.

## Developer connection and verification

Use the standalone probe from the scanner machine. It needs only HTTPS, its private machine credential/key and explicit trust/certificate files:

```sh
bin/hsm-probe --url "$HSM_SCANNER_URL" \
  --credential-file "$SCANNER_CREDENTIAL_FILE" --ca-file "$SCANNER_SERVER_CA" \
  --client-cert "$SCANNER_CLIENT_CERT" --client-key "$SCANNER_CLIENT_KEY" --json
```

Expected: a versioned public probe report with classical and PQC mechanism names, visible public key types and retained usage evidence. Server DNS/IP verification stays enabled. No redirect or weaker-authentication fallback is provided. Supply key and credential file references, not secret values in command arguments. A PIN-bearing `--token`/`--pin-file` probe is outside this read-only listener and is denied.

A Python integration can use its own verified TLS stack with client certificates, a private credential file and `GET /api/v1/probe`. Disable unintended proxies, keep a finite timeout, reject redirects and bound downloaded responses. Treat HTTP errors as failures and inspect audit for uncertain outcomes. The supplied `hsm-probe` implements these client contracts and validates the report structure.

Verify denials with synthetic access first: missing client certificate, wrong client CA, a correct key paired with the wrong leaf, a human management credential at the scanner listener, a scanner credential at the management API, a missing scope, private inventory and administrative paths. These attempts must release no probe metadata. Do not test by guessing real token PINs.

## Rotation, expiry, revocation and recovery

Provision a new clientAuth leaf/private key through the approved issuer. Save them privately on the scanner owner’s system. Then stage a new credential with the new certificate:

```sh
bin/hsmctl --url "$HSM_MANAGEMENT_URL" --token-file "$ADMIN_CREDENTIAL_FILE" \
  scanner rotate --name pqc-scanner --certificate-file "$NEXT_CLIENT_CERT" \
  --scopes probe.read,status.read,audit.integrity.read --ttl 24h \
  --output "$NEXT_SCANNER_CREDENTIAL_FILE"
```

After activation, the old credential and old certificate binding fail subsequent requests. Point the scanner at the newly saved files and verify a successful read. An admitted metadata read may execute before authority changes, but an observed expiry/revocation before release withholds its result. There is no exactly-once or network-delivery claim.

To revoke a compromised or retired machine:

```sh
bin/hsmctl --url "$HSM_MANAGEMENT_URL" --token-file "$ADMIN_CREDENTIAL_FILE" \
  scanner revoke --name pqc-scanner
```

Revocation invalidates pending issues too. A trusted administrator recovers lost, expired or revoked access using `scanner rotate` with a reviewed leaf/scope and new output. Machine access never recovers a human administrator or a token PIN. Full-platform cold restore discards archived machine authority; the selected recovered administrator must onboard new scanner access after review. Existing token-store restore preserves current management/scanner authority rather than rolling it back.

## Limits, audit and outage handling

The first profile bounds per-identity requests, global transport admissions, active TLS connections and simultaneous metadata work. TLS connections are capped at four times the request-concurrency budget. The configured maxima are 600 admissions/requests per minute and four metadata requests. Public worker output is capped at 8 MiB, final responses at 16 MiB and usage grouping at 5,000 entries. A scanner request has a 40-second collection deadline. Larger inventories require separate pagination/capacity work.

Authenticated application reads and HTTP denials retain attributed intent/completion, using an immutable machine ID and fixed operation names. Neither URLs, bodies, credentials, PINs nor certificate private keys are logged. Results are buffered until audit completion. Witness, persistence, policy-worker or resource-budget failure denies metadata release. Unknown/expired/rotated access returns 401; route/scope denial returns 403; rate/concurrency denial returns 429. Inspect the audit outcome before retrying mutations through any management channel.

Transport admission rejection and TLS handshake failures happen before authenticated application admission. They use bounded runtime counters rather than fabricating authenticated journal events or logging raw TLS errors. This is not an Internet-scale denial-of-service qualification. Apply intended-environment network protection and agree resource budgets separately.

Existing local management audit diagnostics remain available during witness outages. The scanner listener requires witnessed admission and completion, so it cannot supply read results while the witness is unavailable. Restore the original witness and verify integrity before retrying scanner reads. Existing native policy and cryptographic enforcement remain in place.

## Disposable qualification and cleanup

Build the candidate images and create a private-context cluster using the [audit rehearsal procedure](witnessed-audit.html#run-the-disposable-kubernetes-rehearsal). Before its cleanup:

```sh
KUBECONFIG="$AUDIT_PRIVATE/kubeconfig" python3 tests/qualify_audit.py \
  --context "kind-$AUDIT_CLUSTER" --hsm-image hsm-lab/server:audit \
  --client-image hsm-lab/client:audit --witness-image hsm-lab/witness:audit \
  --scanner --output outputs/scanner-qualification.json
```

The suite provisions synthetic certificates and scanner credentials, contacts the TLS service from a separate pod without HSM volumes, runs the independent Go probe, tests scope/lifecycle/denial and witness-failure contracts, and retains the original native signing/audit checks. It removes only its namespace, private processes and temporary secrets. Delete only the private cluster created for the procedure. The working lab and its credentials are not used. The [local ARM64 receipt](assets/scanner-qualification.json) records **19 passing acceptance groups** with selected source/image fingerprints, namespace cleanup and private-cluster/context continuity. CI repeats the scanner slice on AMD64 with a commit-specific receipt. Earlier connection, strict-certificate and transport-pressure failures remain under `outputs/`; no failed receipt is relabelled. Fixture certificates include explicit issuer/key identifiers and signing usage for strict verification, and contract checks wait for TLS connection teardown before testing application permissions. The first CI scanner run encountered a refused tunnel connection after negative TLS checks; its FAIL receipt is retained as `outputs/scanner-first-ci-fail.json`. Negative TLS and authorization cases now run directly from the separate scanner pod, while the host standalone client still verifies the loopback tunnel path. Bounded pod, process and runtime-counter diagnostics are retained on failure. Host administrators remain trusted; remote environment acceptance, full HTTPS management/console, partition-scoped scanner access and Internet capacity remain separate gates.


## Working-lab activation preparation

Follow the [working-lab activation plan](activation-plan.html) for fresh encrypted backup custody, isolated recovery acceptance, existing-key/PIN preservation, operator decisions and ordered enrollment/retention/scanner gates. Preparation does not bind the live store or publish an endpoint. A witnessed full restore against the live witness fences its older writer and is not a parallel rehearsal.
