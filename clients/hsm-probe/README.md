# Standalone authenticated HSM probe

This independent Go module uses only the standard library. It has no dependency on
Kubernetes, Docker, PKCS#11 modules, SQLite, the HSM engine, or the server's Go module.
It consumes the documented `/api/v1/probe` JSON contract over HTTP(S).

Build from this directory, which can be copied outside the HSM checkout:

```sh
CGO_ENABLED=0 go build -trimpath -o hsm-probe .
go test -race ./...
```

Run with an existing private management credential file:

```sh
chmod 600 /private/path/auditor.key
./hsm-probe --url http://127.0.0.1:8084 \
  --credential-file /private/path/auditor.key
./hsm-probe --url http://127.0.0.1:8084 \
  --credential-file /private/path/auditor.key --json --output report.json
```

For private/secret metadata, use an existing operating-role credential and the
selected token's normal-user PIN file:

```sh
./hsm-probe --url http://127.0.0.1:8084 \
  --credential-file /private/path/operator.key \
  --token TOKEN_SERIAL --pin-file /private/path/user.pin --json
```

Credentials and PINs never go in command arguments. `--credential-stdin` is an
alternative to the management credential file. PIN files preserve spaces and
remove trailing CR/LF. Private input files require restrictive POSIX permissions;
new output files have mode 0600 and are never overwritten. Windows file ACLs need
separate operator configuration and qualification.

Remote endpoints require HTTPS with system CA trust. Add a private lab CA using
`--ca-file /private/path/ca.pem`. There is no insecure TLS option, redirect following,
automatic retry, or environment-proxy forwarding. Loopback HTTP is accepted for
the local lab only. The default timeout is 120 seconds; responses are limited to
16 MiB and must contain a single complete version-1 JSON report.

Text and JSON keep inventory scopes, unknown identifiers, successful execution
counts, historical uncertainty, queries, failed/denied/unresolved calls, and the
server's report boundaries. JSON includes client version, target, collection time
and the validated report. Unknown response fields are not exported. No response
body is printed on HTTP errors. Text output strips terminal control characters.

This is authorized API inspection, not unauthenticated network reconnaissance or
an independent verification of the server's audit integrity. The API can describe
PKCS#11 activity; it does not provide a complete product-wide cryptographic bill
of materials. Private key values and seeds are not requested.

See the platform's generated `external-probe.html` guide for deployment, examples,
expected results, verification and troubleshooting. Linux/macOS source builds are
supported by this slice; tested client platforms are recorded in the evidence.
