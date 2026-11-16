Blurb: Recover lost, expired or revoked management access without replacing token keys or resetting PINs.

## Recover one identity through another administrator

An active administrator can replace an existing identity’s credential. Recovery retains its name, role, token keys and PINs. It issues a pending credential; old access is replaced only after the CLI saves and activates the replacement.

```sh
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/admin.key \
  credential recover --name developer-one --ttl 24h \
  --output /private/path/developer-one-recovered.key
bin/hsmctl --url http://127.0.0.1:8084 \
  --token-file /private/path/developer-one-recovered.key credential status
```

**Expected:** the replacement authenticates, its role is unchanged, expiry is 24 hours, and every previous credential and console session for that identity fails. Deliver it through an approved secret channel, then have the person rotate it. Recovery does not recreate a missing identity or promote an operator to administrator.

## Recover all-administrator lockout on local Kubernetes

This is a trusted cluster-operator procedure. It stops the single-instance HSM workload briefly, mounts the existing claim in a recovery pod, writes and verifies a private replacement before activation, exports it to a new owner-only host file, restores the original replica count, and deletes the recovery pod after a successful save. Gateway/application sessions are invalidated by the workload restart. It never deletes the claim, token objects or PIN state.

Run from the checkout. Use the name of an **existing administrator** and a new output path:

```sh
HSM_CONTEXT=$(cat .lab/kube-context)
python3 scripts/recover-management.py --context "$HSM_CONTEXT" \
  --namespace hsm-lab --name lab-owner --confirm lab-owner \
  --output "$HOME/.config/hsm-lab/lab-owner-recovered.key"
export HSM_CREDENTIAL_FILE="$HOME/.config/hsm-lab/lab-owner-recovered.key"
make start
bin/hsmctl --url http://127.0.0.1:8084 --token-file "$HSM_CREDENTIAL_FILE" credential status
```

**Expected:** recovery succeeds with a 24-hour credential, the original deployment resumes if previously running, and private saving reports only the file location. Then rotate normally into a new file, update the environment variable, inspect audit, and verify token inventory or a known signature. The `.lab/kube-context` selection is explicit; the script does not change other namespaces.

For an original installation whose only administrator is bootstrap `admin`, recover `--name admin --confirm admin`, then create a named administrator and complete onboarding. The old `/data/bootstrap-admin.key` file remains invalid. Do not overwrite it to make old scripts work; use individual credentials.

The daemon and recovery command share an advisory data-directory lock. Recovery refuses while the daemon holds it. Cluster/host administrators can bypass software controls and remain trusted. Use this procedure only with authority to administer the selected lab.

## Interrupted recovery

The script retains a `credential-recovery-*` pod if recovery or export fails and prints its name. Do not delete that pod until you have determined whether activation happened and saved any replacement. Its credential resides in a private memory-backed volume and is lost if the pod/node disappears. If it is lost, repeat offline recovery into a new pod and output file. Inspect the offline-recovery audit outcome; an interruption can remain unresolved.

To export from a retained successful pod without printing the credential, resume the deployment, wait for readiness, and pipe the retained file into the CLI:

```sh
kubectl --context "$HSM_CONTEXT" -n hsm-lab scale deployment/hsm-lab --replicas=1
kubectl --context "$HSM_CONTEXT" -n hsm-lab rollout status deployment/hsm-lab
kubectl --context "$HSM_CONTEXT" -n hsm-lab exec RECOVERY_POD -- cat /run/recovery/credential.key |
  bin/hsmctl --url http://127.0.0.1:8084 --token-stdin credential save \
    --output /private/path/recovered.key
```

Verify the saved credential, then delete only that retained recovery pod. If the original workload was stopped, restore its original replica count after testing. A host output-file collision never overwrites an existing credential.

## Direct stopped-service command

For a host-managed deployment, stop the daemon, preserve its data directory, and run under the same filesystem identity:

```sh
hsm-server recover-management --data-dir /private/path/lab-data \
  --name lab-owner --output /private/path/recovered.key --ttl 24h
```

This command requires an existing management database and administrator. It writes a private credential and activation ticket before replacing access, records intent/completion, and does not load the cryptographic engine. Restart the daemon and verify the replacement.

## Keep recovery boundaries clear

Management recovery is different from [SO recovery of a user PIN](provisioning.html) and [age-encrypted token backup recovery](recovery.html). Management recovery does not recover an unknown SO PIN, export protected key material, undo token destruction, or provide hardware tamper guarantees. Keep a second administrator and a practiced token backup workflow.

## Persist the management credential selection

After saving or rotating an individual credential, run:

```sh
./scripts/labctl configure --credential-file /private/path/current-admin.key
make status
```

The checkout’s private `.lab/management-profile.json` holds a context-bound reference, not the credential. Lifecycle status, audit, probes, monitoring and diagnosis reuse it across terminal sessions and reboots; explicit `HSM_CREDENTIAL_FILE` takes precedence. Configured credential errors fail visibly, without bootstrap fallback. Run `make start` to establish the website connection after reboot, and reconfigure the path after rotation or recovery.

## When the whole data store is lost

This administrator-recovery workflow assumes the existing PVC/database still exists. For lost storage, use [complete platform recovery](platform-recovery.html) into a new PVC. Archived credentials, cookies, tickets and grants stay disabled; the selected individual administrator receives a privately saved replacement. Do not point the working management profile at a rehearsal instance.


## Opt-in witnessed audit stores

The [P3 audit profile](witnessed-audit.html#recover-an-individual-administrator-while-retaining-the-witness) requires the original witness configuration for offline recovery. Use `--witness-config` with the stopped service's existing private store. Recovery verifies and extends the witnessed history before reporting success. Missing configuration, a stale restored database or unavailable witness cannot select local-only fallback. The normal working lab continues to use its current local-audit recovery procedure.
