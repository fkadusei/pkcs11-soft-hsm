Blurb: Request access, receive your own credential, connect safely, and prove your first operation without redeploying the shared lab.

## Before you join

Use this guide when an administrator already runs the lab. You do not need to initialize the lab or retrieve its bootstrap credential. For your own new installation, follow the [quickstart](quickstart.html) and [administrator onboarding](onboarding.html) instead.

There is no self-service registration or built-in credential-delivery service. An administrator approves access and provisions your identity. The management console/API, PKCS#11 application socket, and Kubernetes permissions are separate access paths.

| Path | What you need | First success |
| --- | --- | --- |
| Console / management API | Individual management credential and approved connection | Your identity and role are correct |
| Auditor | Auditor credential; no token PIN or client shell | Authenticated public algorithm report |
| Developer / operator | Operator credential for management work; assigned token user PIN and approved client session for PKCS#11 | Independently verified signature and rejected modified message |
| Cluster operator | Separately approved Kubernetes authority | Approved port-forward or client session |

The current lab is a trusted training environment. Management roles apply across the lab, not through per-token user ACLs. PKCS#11 calls use the gateway socket, policy and token PIN; they do not present a management bearer credential. An auditor given a client socket and a user PIN could therefore perform native crypto operations. Keep auditor access to the console/API, and use separate lab instances when participants require stronger isolation.

## 1. Request access

Send a request through your team's normal approval channel. This checklist contains no secrets:

```text
Preferred identity name:
Purpose / exercise:
Requested management role: operator or auditor
Requested access period and review/end date:
Token label/serial needed, or request a disposable training token:
Connection needed: console/API only, or an approved PKCS#11 client session:
Whether Kubernetes access is already approved:
Approved secret-delivery channel:
```

Ask the administrator to return the lab URL, connection method, identity name/role, credential expiry, token label and serial where applicable, and a recovery/contact procedure. Ask the repository maintainer for read access if you need the source; the repository is private. An administrator can also supply trusted built CLI tools. Build them from a checkout with `make cli external-probe`; host requirements are described in [onboarding](onboarding.html) and [the external-client guide](external-probe.html).

### Choose the least authority needed

| Management role | Intended use | Important limit |
| --- | --- | --- |
| Auditor | Read status, public inventory, policies and audit evidence | No private/secret API inventory or key operations |
| Operator | Normal-user key workflows and own credential rotation | Token provisioning, policy and people administration are unavailable |
| Security officer | Token provisioning, policy and authorized token backup/recovery | Does not manage people or grant identities |
| Administrator | People, recovery and all management actions | Reserve for administering the service |

A management credential is not an SO PIN or a token user PIN. Normal key operations still need the assigned user PIN. Do not request another person's administrator credential, the retired bootstrap file, a shared kubeconfig, or the engine/token-store files.

## 2. Administrator: provision and deliver access

The following example assumes an approved **operator** request. Use `--role auditor` for read-only participants. Provisioning requires your own active administrator credential, including after bootstrap retirement. Define these non-secret variables in your administrator terminal, replacing the paths and name:

```sh
HSM_URL=http://127.0.0.1:8084
ADMIN_CREDENTIAL_FILE=/private/path/your-admin.key
JOIN_NAME=developer-one
JOIN_HANDOFF_DIR=/private/path/approved-handoff
```

Choose a new private handoff directory outside the checkout, preferably on an encrypted disk:

<!-- verify: admin-issue -->
```sh
umask 077
mkdir -m 700 "$JOIN_HANDOFF_DIR" &&
bin/hsmctl --url "$HSM_URL" --token-file "$ADMIN_CREDENTIAL_FILE" \
  credential onboard --name "$JOIN_NAME" --role operator --ttl 24h \
  --output "$JOIN_HANDOFF_DIR/initial.key"
```

**Expected:** the CLI saves an owner-only file before activation, verifies the new identity, and prints its name and file location rather than the credential. This handoff credential is already active and expires in 24 hours. Its `.pending.json` ticket is retained for interrupted activation; after verified activation, the recipient needs the credential file, not the ticket. If issuance was interrupted, the administrator follows [activation recovery](credentials.html#resume-an-interrupted-activation) before delivery.

Deliver `initial.key` through the approved secret manager or encrypted file-transfer channel, with verified recipient identity. The product does not send it for you. Do not paste it into chat, email, tickets, URLs or shell arguments. Deliver the token PIN separately, only to participants approved to use that token. Retain the SO PIN with the responsible custodian. The recipient rotates the delivered credential immediately so retained handoff copies stop authenticating. Administrators still have recovery authority.

A security officer or administrator provisions a uniquely labelled disposable training token when needed, records its serial, and supplies its normal-user PIN separately. Initializing a token refreshes the gateway and can invalidate sessions, so coordinate it with existing users. Never reset an existing shared token to prepare a new participant.

## 3. Establish the approved connection

`localhost` always means the computer running your browser or CLI. A link to the administrator's `localhost:8084` does not connect your laptop to theirs.

### On the host running the lab

Use the already running `http://127.0.0.1:8084/` console and `/docs/`. The owner manages `make start` and lifecycle operations. Joining does not require `make deploy`, `make stop`, `make qualify`, bootstrap onboarding or a new cluster.

### From another computer with approved Kubernetes access

The administrator must first arrange reachable cluster access, separate authorization and the correct context. That context must reach the API server from your computer; copying the administrator’s local configuration is not a connection setup procedure. Do not grant broad cluster access just to obtain an HSM operator role. With an approved context, set the supplied values:

```sh
HSM_CONTEXT=administrator-supplied-context
HSM_NAMESPACE=hsm-lab
```

In a dedicated terminal, keep this loopback-only connection running:

<!-- verify: connection -->
```sh
kubectl --context "$HSM_CONTEXT" -n "$HSM_NAMESPACE" \
  port-forward --address 127.0.0.1 service/hsm-lab "${JOIN_PORT:-18084}:8080"
```

**Expected:** `Forwarding from 127.0.0.1:18084 -> 8080`. Open `http://127.0.0.1:18084/` and set the endpoint in your working terminal:

```sh
HSM_URL=http://127.0.0.1:18084
```

If that port is occupied, set `JOIN_PORT` to another free local port before forwarding and update the URL accordingly. Stop only your own foreground forward with Ctrl-C. Pod replacement can end it; reconnect to the service. Do not bind it to `0.0.0.0` or change the Service to publish the lab.

If you have no approved Kubernetes access, ask the administrator for an approved local session or managed access arrangement. Do not copy their kubeconfig. An existing verified HTTPS management API can be used with the [external client](external-probe.html#endpoint-and-trust-configuration); configuring remote HTTPS, SSH, identity federation or network exposure is outside this walkthrough. The current console login flow is qualified through local HTTP forwarding. There is no remote PKCS#11 TCP endpoint: native examples run in an approved Linux client environment using the private gateway socket.

## 4. Save, rotate, and verify your identity

Create your own private directory outside the checkout. The examples use `JOIN_DIR`; choose a per-lab location:

<!-- verify: recipient-directory -->
```sh
umask 077
JOIN_DIR="${JOIN_DIR:-$HOME/.config/hsm-lab/joined}"
mkdir -p -m 700 "$JOIN_DIR" &&
chmod 700 "$JOIN_DIR"
```

Save the delivered file there as `delivered.key` using the approved transfer tool, apply `chmod 600 "$JOIN_DIR/delivered.key"`, and avoid symlinks. Check its permissions without displaying its contents. Owner-only files are plaintext to authorized processes while the laptop is unlocked; use host disk encryption and approved secret storage.

<!-- verify: delivered-status -->
```sh
bin/hsmctl --url "$HSM_URL" --token-file "$JOIN_DIR/delivered.key" credential status
```

**Expected:** your approved name and role, `active` state and the handoff expiry. Stop if the identity/role is wrong. Rotate into a new file using the approved normal credential lifetime; this example uses 90 days:

<!-- verify: recipient-rotate -->
```sh
bin/hsmctl --url "$HSM_URL" --token-file "$JOIN_DIR/delivered.key" \
  credential rotate --ttl 2160h --output "$JOIN_DIR/member.key" &&
bin/hsmctl --url "$HSM_URL" --token-file "$JOIN_DIR/member.key" credential status &&
bin/hsmctl --url "$HSM_URL" --token-file "$JOIN_DIR/member.key" request GET /api/v1/me
```

**Expected:** activation verified, your role unchanged, generation increased and a new expiry. The CLI never overwrites an existing file. Verify the old handoff is rejected:

<!-- verify: old-handoff-rejected -->
```sh
bin/hsmctl --url "$HSM_URL" --token-file "$JOIN_DIR/delivered.key" credential status
```

**Expected:** nonzero exit with HTTP 401. Only after that check, remove obsolete delivery copies from both ends and the delivery system under its retention procedure. Deleting a file alone does not revoke it, and filesystem removal does not promise forensic erasure. Expiry is not a fixed access-approval end date: self-rotation can extend a credential's lifetime. The administrator must revoke access at the approved end date.

Open the supplied console URL, enter the credential from `member.key` using your own private file/secret manager, and select **Enter the lab**. Confirm your name/role, and inspect **Access & onboarding** for expiry. Console sessions last up to 30 minutes and never beyond credential expiry. Do not run administrator **setup-complete** or retire any bootstrap account as a joining user.

Owner-managed lifecycle tools can use a persistent [management profile](credentials.html#persist-the-management-credential-selection). A joiner with a standalone forward can use the explicit `--url` and credential file throughout; they do not need to take over the owner's supervisor or save a lifecycle profile.

## 5. Verify a first operation

### Everyone: authenticated public discovery

This read-only operation works for auditors as well as operators:

<!-- verify: first-probe -->
```sh
bin/hsm-probe --url "$HSM_URL" --credential-file "$JOIN_DIR/member.key" \
  --json --output "$JOIN_DIR/first-probe.json" &&
python3 - "$JOIN_DIR/first-probe.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert r['inventory_request']=='public token key objects'
assert r['report']['version']==1 and r['report']['generated_at']
assert isinstance(r['report']['tokens'],list)
print('PASS authenticated public algorithm discovery')
PY
```

**Expected:** a private report file and the PASS line. Read named mechanisms, inventory scopes and usage boundaries in [the probe guide](probe.html). A successful report proves authenticated discovery, not successful cryptography or absence of hidden private/secret keys. Use a new report filename when repeating the command.

### Developers: sign and verify independently

This branch additionally requires an assigned training token/PIN and an approved client shell. An HSM management role does not grant Kubernetes `exec` permission. Kubernetes/container access is trusted authority and must be approved separately; do not assume pod-exec access is constrained to the client container or by the HSM role. Alternatively, have the responsible cluster operator provide a supervised client session.

Where that authority is already approved:

```sh
kubectl --context "$HSM_CONTEXT" -n "$HSM_NAMESPACE" \
  exec -it deployment/hsm-lab -c client -- bash
```

Inside the approved client shell, enter only the assigned user PIN at the silent prompt. Set the administrator-supplied unique label and serial:

```sh
export HSM_TOKEN_LABEL=assigned-unique-training-label
export HSM_TOKEN_SERIAL=assigned-token-serial
```

<!-- verify: signing -->
```sh
umask 077
join_tmp=$(mktemp -d /tmp/hsm-join.XXXXXX)
trap 'rm -f "$join_tmp/user.pin"; rmdir "$join_tmp"' EXIT
read -r -s -p 'Assigned token user PIN: ' join_pin
printf '\n'
printf '%s' "$join_pin" > "$join_tmp/user.pin"
unset join_pin
export HSM_PIN_FILE="$join_tmp/user.pin"
export HSM_PKCS11_MODULE=/opt/p11-kit-client.so
export P11_KIT_SERVER_ADDRESS=unix:path=/run/gateway/pkcs11.sock
python3 - <<'PY' && python3 /opt/examples/python/sign.py
import os,PyKCS11 as P
p=P.PyKCS11Lib();p.load(os.environ['HSM_PKCS11_MODULE'])
try:
    matches=[s for s in p.getSlotList(True) if p.getTokenInfo(s).label.strip()==os.environ['HSM_TOKEN_LABEL']]
    assert len(matches)==1, 'Training token label missing or ambiguous; ask the administrator'
    assert p.getTokenInfo(matches[0]).serialNumber.strip()==os.environ['HSM_TOKEN_SERIAL'], 'Token serial mismatch'
    print('PASS assigned token identity and gateway discovery')
finally:p.unload()
PY
```

**Expected:** `PASS Python PKCS#11 signing; independent verification and modified-message rejection`. The example creates temporary RSA-2048 session objects, signs through the gateway, verifies outside the module with Python cryptography, and rejects a modified message. It does not export a private key or create a persistent application key. Inspect the audit metadata with the responsible operator; native-call actors identify server-side application processes, not individually authenticated humans.

Exit the shell to remove its private temporary PIN file. Do not leave a PIN in a shared client container. File permissions do not isolate people who share its Unix UID; dedicated instances are appropriate when participants must be isolated. Continue with [the developer path](developer.html), [PKI](lab-pki.html), then [encryption and wrapping](lab-encryption.html). Auditors stop at discovery and evidence inspection.

## Troubleshooting and cleanup

| Symptom | Action |
| --- | --- |
| Cannot reach the URL | Check which computer owns localhost, the approved endpoint and your foreground forward; contact the owner rather than redeploying |
| HTTP 401 | Check endpoint, credential path, expiry or revocation; ask an active administrator for [recovery](credential-recovery.html) |
| HTTP 403 | Confirm the approved role; an auditor cannot perform private API inventory or key operations |
| Output file already exists | Choose a new filename; do not overwrite a credential or earlier evidence |
| Token missing, ambiguous or serial mismatch | Stop and confirm the assigned unique label/serial before attempting a PIN |
| Incorrect PIN | Stop; do not loop or guess. Failures count toward the persistent retry limit |
| No client-shell authorization | Complete public discovery, then request an approved client environment; do not borrow cluster credentials |

At the end of access, the administrator uses [credential revocation](credentials.html#expiry-and-revocation-exercise) and verifies rejection. Native PKCS#11 access must also be removed separately: revoke client/cluster access, coordinate termination of existing client sessions with the owner, and have the token custodian rotate or recover the assigned user PIN where appropriate. Revoking a management credential alone does not invalidate an already known token PIN. Participants remove obsolete local credential/PIN files, their own reports under the agreed evidence policy, and their own connection. Do not stop the shared workload or delete its namespace/PVC. Token cleanup belongs to the responsible custodian; do not destroy other users' keys.

## Verification evidence

The guide's marked command blocks are executable fixtures for `tests/qualify_join.py`. The verifier uses its own disposable namespace, local loopback forwarding and temporary private directories. It simulates approved file delivery locally; it does not send secrets to an external service, configure remote access, or alter an existing user's identity/token. It checks operator and auditor access, handoff rejection after rotation, the real console session API, authenticated discovery, token-selector rejection, signing with independent positive/negative verification, PIN-file cleanup, and removal of session objects. See [qualification evidence](verification.html#join-an-existing-lab).

## Planned access changes do not change joining today

Follow the commands above for the current trusted training model. Future application identities, partitions, key permissions and secure external interfaces are [planned](hsm-evolution.html), not an invitation service or an already available remote crypto endpoint. Joining grants and connection setup will be updated and requalified with each implemented milestone. Do not redeploy, share administrator credentials or expose the Unix socket to obtain the planned features.

## Joining an opt-in P1 partition

The default joining commands above retain their existing scope. In [P1 membership mode](partition-membership.html), the administrator must additionally grant explicit partition membership and assign an operating identity to its own preprovisioned endpoint. Auditors receive metadata membership only. Do not share socket mounts or assume a management credential authorizes native key use. Full recovery requires reviewed membership/assignment regrant and fresh admission; old credentials remain revoked. Kubernetes administration is trusted and is not an ordinary participant privilege.


## Dedicated external scanner access

Use [the secure scanner guide](secure-scanner.html) for the opt-in mTLS listener, certificate-bound machine credentials, narrow scopes, private staged saving, rotation/expiry/revocation, request limits and independent probe verification. The profile requires an unpartitioned witnessed store and has a separate OpenAPI. Human console credentials and token PINs keep their existing workflows. Installing the code does not enable a listener for the working lab.
