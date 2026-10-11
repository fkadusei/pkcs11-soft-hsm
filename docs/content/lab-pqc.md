Blurb: Verify ML-DSA signatures outside the gateway, and prove ML-KEM key agreement without extracting the HSM secret.

## Prerequisites

Complete the [quickstart](quickstart.html), [signing lab](lab-signing.html) and [PQC developer guide](pqc.html). Start the lab with `make start`; check `make status`. Upgrade both server and client images together and follow [policy enablement](pqc-operations.html) on existing installations. Initialize a disposable token named `development-signing` or select another unique token label.

The examples run in the Linux client sidecar. Open a shell using the saved Kubernetes context:

```sh
kubectl --context "$(cat .lab/kube-context)" -n hsm-lab exec -it deployment/hsm-lab -c client -- bash
```

Prepare the normal-user PIN without putting it in command arguments or shell history:

```sh
umask 077
read -r -s -p 'Token user PIN: ' token_pin
printf '\n'
printf '%s' "$token_pin" > /tmp/application.pin
unset token_pin
export HSM_PIN_FILE=/tmp/application.pin
export HSM_TOKEN_LABEL=development-signing
export HSM_PKCS11_MODULE=/opt/p11-kit-client.so
openssl version
```

Expected: OpenSSL 3.5 or later in the pinned client image. Use the token's user PIN; the management credential and SO PIN cannot substitute for it.

## ML-DSA signing

```sh
python3 /opt/examples/pqc/demo.py sign --parameter-set 65
```

Expected: `PASS ML-DSA-65: gateway signature, OpenSSL verification, message/signature rejection`. The script generates a session key pair, signs a message through PKCS#11, exports the public value as SubjectPublicKeyInfo and invokes:

```sh
openssl pkeyutl -verify -rawin -pubin -keyform DER \
  -inkey public.der -in message -sigfile signature
```

That command illustrates the verifier used inside the script's temporary directory. The example changes the message and signature separately and requires verification failure. Public-key AlgorithmIdentifier parameters are absent; the exported representation is not a private-key backup.

## ML-KEM establishment and confirmation

```sh
python3 /opt/examples/pqc/demo.py kem --parameter-set 768
```

Expected: `PASS ML-KEM-768` with protected-secret and tampered-ciphertext confirmation checks. Encapsulation yields 1088 ciphertext bytes and a protected secret handle. Decapsulation produces another handle. HMAC-SHA256 over a fixed challenge must match. The script also performs OpenSSL encapsulation against the token's exported public key:

```sh
openssl pkeyutl -encap -pubin -keyform DER \
  -inkey public.der -out ciphertext -secret secret
```

It decapsulates that public ciphertext through the gateway and compares the HSM HMAC with the HMAC computed from the external test secret. The external secret remains in a private temporary directory and is deleted when the exercise exits. The HSM secret cannot be read using `CKA_VALUE`.

A bit-flipped ciphertext of the correct length produces a different confirmation tag. This is ML-KEM implicit rejection; successful decapsulation alone is not proof that the intended key was established.

## All parameter sets

```sh
python3 /opt/examples/pqc/demo.py all
```

Expected: six algorithm PASS lines and a final PASS reporting released session objects. This runs ML-DSA-44/65/87 and ML-KEM-512/768/1024.

## Troubleshooting

| Symptom | Inspect / action |
|---|---|
| `GetInterface(3.2)` fails | Rebuild and deploy both pinned images; an old client lacks the KEM interface |
| `0x00000070` / mechanism invalid | Check current allowlist and enabled engine mechanisms; use the PQC operator guide |
| `0x000000a0` / incorrect PIN | Stop guessing; check the selected token and its normal-user PIN |
| `0x000000a4` / PIN locked | Follow authorized SO recovery; the persistent counter survives restarts |
| Token selector does not match once | Use one unique label or the binding's serial selector; do not assume slot zero |
| External verifier rejects the valid case | Check OpenSSL version, public-key OID, pure-signature mode and empty context |
| Damaged KEM ciphertext returns success | Check the confirmation mismatch; correct-length implicit rejection is expected |
| Service unavailable | Run `make diagnose`, inspect audit and resolve the outage before retrying mutations |

## Cleanup and evidence

```sh
rm -f /tmp/application.pin
unset HSM_PIN_FILE HSM_TOKEN_LABEL
exit
```

Session objects disappear on closing the example's session. The separate qualification harness creates persistent disposable keys for backup/restore testing, then destroys them. It retains a labeled qualification token and audit history. Run `make qualify-pqc` from the host only during a maintenance lab: it briefly changes policy, enables an outage exercise and restores a snapshot of the whole token store. Do not overlap it with application work. See [PQC evidence](pqc-verification.html).
