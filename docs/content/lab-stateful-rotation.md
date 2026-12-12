Blurb: Rehearse finite LMS/XMSS capacity, verified warnings, replacement trust and retirement on disposable keys.

## Prerequisites and boundary

Use a **disposable unpartitioned witnessed** deployment with the LMS/XMSS mechanisms explicitly enabled. You need an administrator management credential, the token normal-user PIN, a client container with only its gateway socket, and the original pinned witness. Never make a recovered witness writable to resume an old key.

Run the complete automated exercise from a fresh checkout. It creates its own kind cluster, synthetic keys/PINs and PVCs, then removes them:

```sh
. deploy/versions.env
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target hsm -t hsm-lab/server:stateful-qualification .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target client -t hsm-lab/client:stateful-qualification .
docker build --build-arg "SOFTHSM_SHA256=$SOFTHSM_SHA256" --target witness -t hsm-lab/witness:stateful-qualification .
python3 tests/qualify_stateful.py --output outputs/stateful-rotation-rehearsal.json
```

Expected: a passing receipt with budget, planned rotation, witness-outage and recovery checks plus `owned_cluster_cleaned: true`. Use a new output name on each run. The qualifier executes the steps below against its own synthetic store. For manual practice, run them inside another disposable witnessed deployment; the qualifier's cluster is deleted when it finishes.

## Read and set warning thresholds

The authenticated budget route needs a management credential but no token PIN. It reports identities in the verified witness journal, including a registration whose object creation might have failed. Confirm object presence and label through PIN-protected inventory before changing application trust.

```sh
bin/hsmctl --url "$HSM_URL" --token-file "$MANAGEMENT_CREDENTIAL_FILE" \
  request GET /api/v1/stateful/budgets
```

Default warning/critical counts are **8/4 for LMS** and **128/64 for XMSS**. An administrator can change notice thresholds without changing signing state. For synthetic keys:

```sh
cat > stateful-budget-policy.json <<'JSON'
{"lms_warning":31,"lms_critical":30,"xmss_warning":1023,"xmss_critical":1022}
JSON
bin/hsmctl --url "$HSM_URL" --token-file "$MANAGEMENT_CREDENTIAL_FILE" \
  request PUT /api/v1/stateful/budgets/policy stateful-budget-policy.json
```

Expected: auditors can read; only administrators can change thresholds. Critical must be positive and below warning, and warning below capacity. A witness/audit outage makes the report unavailable. Console notices appear while the console is open; there is no desktop notification or automatic rotation.

## Prepare replacement trust

Run these inside the disposable client. They prompt for the token user PIN or accept an owner-only `--pin-file`; never put a PIN in an argument. `--module` selects a different PKCS#11 client module for migration exercises.

```sh
python3 /opt/examples/stateful/demo.py --token "$TOKEN_SERIAL" --algorithm LMS
python3 /opt/examples/stateful/use.py --token "$TOKEN_SERIAL" --algorithm LMS --id "$OLD_ID"
python3 /opt/examples/stateful/rotate.py --token "$TOKEN_SERIAL" --algorithm LMS --old-id "$OLD_ID"
```

The first command creates an old key and signs once, returning its 16-byte object ID. The second signs with that existing key and verifies independently. The third creates a new key, verifies its signature independently and checks that the old public key rejects it. Both keys remain present. Repeat with `--algorithm XMSS` and another synthetic key.

Set `TOKEN_SERIAL` to the exact disposable serial before the first command. After it prints `object_id`, set `OLD_ID` to that 32-character hex value before running the second and third commands. The retirement request below also reads `OLD_ID` from the environment.

The budget API's `id` matches `authority_id` printed by the examples. The token's `CKA_ID` is the separate `object_id`/`old_id` used to select or retire objects. Match the API row by `authority_id` before acting; do not persist session or object handles.

## Cut over and retire

Update the consuming application's exact public key or certificate reference. Verify a new signature under that reference, and confirm an old signature is rejected under it. The qualifier checks both algorithms with independent reference verifiers.

After application acceptance, destroy the old pair through the authenticated management workflow. Supply the normal-user PIN interactively in a private request file:

```sh
python3 - <<'PY'
import getpass, json, os
fd=os.open('stateful-retire-request.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,'w') as f:
    json.dump({'pin':getpass.getpass('Token user PIN: '),'confirm':os.environ['OLD_ID']},f)
PY
bin/hsmctl --url "$HSM_URL" --token-file "$MANAGEMENT_CREDENTIAL_FILE" \
  request POST "/api/v1/tokens/$TOKEN_SERIAL/keys/$OLD_ID/destroy" stateful-retire-request.json
```

Expected: the old public identity becomes `retired` with zero usable signatures. The replacement has its own budget and still signs. A failed destruction response may be uncertain; inspect the audit and budget report before retrying. Remove the PIN request file through your approved private-file cleanup procedure.

## Verification and cleanup

The [stateful evidence](stateful-signatures.html#evidence) covers healthy → warning → critical transitions, role and threshold denials, unavailable-witness read failure, different public identities, independent verification, retirement and post-recovery signing. Repeated budget reads consume no indices. The [operator guide](operator.html) explains separate management credentials and token PINs.

For an interactive disposable deployment, restore the default threshold policy after the exercise and delete the disposable namespace/cluster and its synthetic volumes. The automated qualifier cleans up its own cluster. Synthetic keys are never production identities.
