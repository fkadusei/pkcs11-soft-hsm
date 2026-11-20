Blurb: Run an independent host client against the authenticated API, with portable builds and explicit evidence boundaries.

## What makes this client external

`clients/hsm-probe` is a separate Go module. It uses only the standard library and communicates with `/api/v1/probe` over HTTP(S). It does not load PKCS#11, mount the token store, query SQLite, execute `kubectl`, or import the HSM server module. A compiled binary needs neither Go nor the repository to run.

The client receives the same named capabilities, scoped key metadata and retained usage evidence as the console. It provides text output and a versioned JSON envelope with client version, target and collection time. It validates the API report version, essential collections/scopes and nonnegative evidence counts; unsupported or incomplete responses fail instead of becoming empty reports. Unknown response fields are not exported.

The client trusts the authenticated API's report. This is not an independent cryptographic verification of the audit store or an unauthenticated scan of arbitrary products. Read [probe boundaries](probe.html) before treating reported mechanism availability or usage as application assurance.

## Build and distribute

From the project root:

```sh
make external-probe
./bin/hsm-probe --version
```

Expected: `hsm-probe 0.1.0`. The binary is built with CGO disabled and has no engine/library dependencies.

To demonstrate independent compilation, copy only the standalone module:

```sh
client_dir=$(mktemp -d)
cp clients/hsm-probe/*.go clients/hsm-probe/go.mod "$client_dir/"
(cd "$client_dir" && CGO_ENABLED=0 go build -trimpath -o hsm-probe .)
"$client_dir/hsm-probe" --version
```

The module requires Go 1.23 or later to build. Its own unit tests run with `cd clients/hsm-probe && go test -race ./...`. Build a Linux target from macOS when required:

```sh
cd clients/hsm-probe
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o ../../bin/hsm-probe-linux-amd64 .
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o ../../bin/hsm-probe-linux-arm64 .
```

Cross-compilation establishes a build result, not runtime qualification. The tested host platform is recorded in [verification](verification.html). Windows ACL configuration and runtime behavior remain unqualified.

## Provide an existing management credential

Use your existing auditor credential for public metadata, or an existing operator/security credential for authenticated private inventory. Management credentials and token PINs are separate. Neither belongs in command arguments.

```sh
chmod 600 /private/path/auditor.key
./bin/hsm-probe --url http://127.0.0.1:8084 \
  --credential-file /private/path/auditor.key
```

For the local lab bootstrap administrator, a trusted Kubernetes operator can deliver the existing credential through stdin without writing or displaying it:

```sh
kubectl --context "$(cat .lab/kube-context)" -n hsm-lab \
  exec deployment/hsm-lab -c hsm -- cat /data/bootstrap-admin.key |
  ./bin/hsm-probe --url http://127.0.0.1:8084 --credential-stdin
```

Here `kubectl` is a credential-delivery step in the shell. The client itself makes only an authenticated HTTP request. No new identity is created. For independent installation on another host, securely provide an existing credential and an authorized HTTPS endpoint rather than the bootstrap delivery command.

## Developer example · Named JSON report

```sh
./bin/hsm-probe --url http://127.0.0.1:8084 \
  --credential-file /private/path/auditor.key \
  --json --output external-probe-report.json
```

Expected: `Probe report saved to external-probe-report.json`. Output files are created with mode 0600 and existing files are never overwritten. Choose a new filename for each observation. Without `--output`, the report goes to stdout.

The JSON envelope contains `client_version`, `target`, `collected_at`, `inventory_request`, optional `selected_token`, and `report`. The report contains token-scoped supported mechanisms, existing visible key types, policy entries, full-retained-history usage and notes. For automation:

```sh
python3 - <<'PY'
import json
from pathlib import Path
r=json.loads(Path('external-probe-report.json').read_text())['report']
mechanisms={m['pkcs11'] for t in r['tokens'] for m in t['mechanisms']}
print('Named PQC mechanisms:', sorted(m for m in mechanisms if 'ML_KEM' in m or 'ML_DSA' in m))
print('Retained audit records:', r['usage']['retained_records'])
for t in r['tokens']:
    print(t['label'], t['inventory_scope'])
PY
```

When the four PQC mechanisms are enabled, expect `CKM_ML_KEM_KEY_PAIR_GEN`, `CKM_ML_KEM`, `CKM_ML_DSA_KEY_PAIR_GEN` and `CKM_ML_DSA`. The server decodes these identifiers even when older OpenSC tools display them numerically. Availability comes from live policy-filtered discovery, not from this list or the client executable.

## Operator example · Authenticated key metadata

Use an existing operating-role management credential plus the selected token's normal-user PIN file:

```sh
chmod 600 /private/path/operator.key /private/path/user.pin
./bin/hsm-probe --url http://127.0.0.1:8084 \
  --credential-file /private/path/operator.key \
  --token TOKEN_SERIAL --pin-file /private/path/user.pin \
  --json --output external-probe-private-metadata.json
```

Expected: the envelope identifies authenticated metadata for the selected token. That token's report scope includes private/secret metadata; other tokens remain public-only. Inspect algorithm names, object class, sensitivity, extractability and available RSA size, EC curve or PQC parameter set. A public/private pair has two objects. Session objects are excluded, and unreadable private inventory is not treated as absent keys.

PINs are sent only in the authenticated POST body and are never printed. PIN files preserve spaces and remove trailing CR/LF. The client requests no private key values or seeds. An incorrect PIN still counts toward the server's persistent retry limit. There are no automatic retries, so investigate an error before another deliberate submission.

## Endpoint and trust configuration

The local lab remains on `http://127.0.0.1:8084` through its supervised loopback port-forward. Run `make start` and `make status` first. The client has no Kubernetes privileges and cannot restart the lab or establish a port-forward itself.

Remote targets require verified HTTPS. The client uses system certificate trust, with optional additional PEM CAs:

```sh
./bin/hsm-probe --url https://hsm.example.internal \
  --credential-file /private/path/auditor.key \
  --ca-file /private/path/lab-ca.pem --json
```

This example assumes an already authorized HTTPS deployment; it does not publish or reconfigure our loopback lab. There is no insecure TLS option. HTTP is restricted to localhost/literal loopback addresses. Redirects are refused, environment proxy settings are ignored, credentials in URL userinfo/query/fragment are rejected, and response bodies are not printed on HTTP errors.

The default request timeout is 120 seconds; `--timeout` accepts a positive duration up to five minutes. Responses are limited to 16 MiB and must be one JSON document with `application/json` content type. Text output strips terminal control characters. A response reflecting authentication inputs is rejected, rather than exported. Private input permissions are enforced on POSIX systems; configure filesystem ACLs separately on other platforms.

## Verify behavior and interpret errors

| Check | Expected result |
|---|---|
| Existing valid management credential | Named report with snapshot and inventory scope |
| Invalid credential | Nonzero exit, HTTP 401, no report |
| Auditor attempting authenticated inventory | HTTP 403 from the server; no privilege fallback |
| Untrusted HTTPS certificate | TLS verification failure; trust the correct CA before retrying |
| Redirecting endpoint | Nonzero exit; credential is not forwarded to another endpoint |
| Missing scope, unsupported version or inconsistent counts | Validation failure rather than misleading output |
| Gateway/policy/audit outage | Error with no new report; investigate server health and audit |
| Reusing an output filename | Refusal to overwrite the earlier evidence |

Usage counters exclude successful length queries. Older ambiguous successful calls remain historical unclassified; legacy functions with no query form can be inferred and are marked as such. Failed, denied and unresolved outcomes stay separate. Counts represent calls, not unique transactions. Audit cannot determine a used key's exact parameter set or protocol from a mechanism number alone.

Run the client source tests and live host qualification:

```sh
(cd clients/hsm-probe && go test -race ./... && go vet ./...)
make external-probe
python3 tests/qualify_external_probe.py --url http://127.0.0.1:8084
```

The qualification helper builds a copy outside the project, checks standard-library-only dependencies, compares external capability IDs with the live API, checks named PQC and legacy uncertainty, and requires an invalid credential to fail. It uses the configured management profile or an explicit `--credential-file PRIVATE_FILE`, with bootstrap delivery only for an unconfigured lab. It creates no accounts, keys or policy changes. Optional `--token SERIAL --pin-file PRIVATE_FILE` additionally qualifies authenticated inventory with an existing token. The helper accepts only a loopback API URL, and writes metadata-only results under `outputs/`.

## Cleanup and evidence custody

Retain report timestamps, target, client version and inventory-scope labels when sharing metadata. Keep management credential and PIN files separate from exported reports. Delete temporary PIN/credential copies after use. Normal probes leave token objects and policy unchanged, while discovery/login reads produce audit entries. Store downloadable reports privately; they contain token labels, key identifiers and operational metadata even though they contain no private key material.

## Credential lifecycle

Management access now supports private saving, staged rotation, expiry and recovery. See [guided onboarding](onboarding.html), [credential lifecycle](credentials.html) and [management recovery](credential-recovery.html). Select an individual private file with `./scripts/labctl configure --credential-file FILE` for persistent lifecycle status, audit and probe access; `HSM_CREDENTIAL_FILE` provides an explicit override. The standalone external client accepts the same file through `--credential-file`. Token PINs and age backup identities remain separate.

## External client support and planned server access

This client already validates an authorized HTTPS API; it does not configure the server, grant network access or qualify external exposure. The [secure external-access gate](hsm-evolution.html#secure-external-access-gate) adds planned service identity, scoped authorization, lifecycle, request limits and audit requirements. A general HTTPS signing/encryption API remains a separate design choice, outside this probe client’s contract.


## Dedicated external scanner access

Use [the secure scanner guide](secure-scanner.html) for the opt-in mTLS listener, certificate-bound machine credentials, narrow scopes, private staged saving, rotation/expiry/revocation, request limits and independent probe verification. The profile requires an unpartitioned witnessed store and has a separate OpenAPI. Human console credentials and token PINs keep their existing workflows. Installing the code does not enable a listener for the working lab.
