Blurb: Prepare a two-drive recovery set, verify exact copies and decryption without exposing secrets, and retain explicit custody/enrollment gates.

**Current recovery warning:** this page's prepared `payload/` and handoff belong to the **former November 21 source PVC**. That store is unavailable, and the owner has accepted recovery into a new retained host-backed PVC. Do not copy the frozen payload to the two drives as the current HSM backup. `.lab/retained-backup-selection.json` identifies the latest encrypted platform archive and receipt; the original age recovery identity remains separate. A new platform-only local pack and inventory were verified; `.lab/current-custody-pack.json` points to them. Since daily backups advance the selected archive, confirm that pack still contains the **latest** selected archive before any drive copy, and rebuild its inventory if it does not. The former witness and activation drafts also require review before any enrollment. See [retained recovery](retained-recovery.html).

<span class="status implemented">LOCALLY PREPARED AND VERIFIED · OFF-DEVICE COPY NOT CONFIRMED</span>

## Two distinct custody destinations

Use **two separately encrypted physical removable drives**, kept separately, with owner-controlled unlock access that does not rely only on this laptop's remembered passwords. Use existing encrypted media; this procedure does not erase or format a drive. The owner must identify and approve the exact destinations before any assistant-performed copy. Device passwords, token PINs and key values never belong in chat, shell arguments or a ticket.

| Destination | Save | Purpose |
| --- | --- | --- |
| Drive A · payloads | Entire prepared `payload/` directory | Encrypted platform/witness/config snapshots, metadata, signed observer checkpoint and pinned recovery software |
| Drive B · recovery identity | The **existing** age recovery identity, outside Drive A's payload folder | Decrypt the existing archives; do not generate a replacement key for these ciphertexts |
| Drive B or another independently trusted record | Expected inventory SHA-256 | Anchor exact file verification independently of the payload/companion receipt |
| Existing protected PIN custody | Independently accessible relevant User/SO PIN records | Operate recovered token keys; archives preserve PIN state rather than reveal forgotten PINs |

The exact local payload, original identity and trusted-digest references are in the private `.lab/offdevice-custody.json`. The owner-readable `.lab/offdevice-custody-handoff.md` supplies the actual file locations and copy/check commands with destination placeholders. The age identity was **not** copied into the payload set, and human management credentials/PIN files were not swept into it. PIN-record availability remains unverified; do not reset/rotate a PIN merely to claim custody completion.

## What the prepared payload contains

| File | Contents and scope |
| --- | --- |
| `platform.age` | Retained, previously rehearsed local-audit format-1 whole-platform snapshot: engine objects and consistent management state |
| `backup.json`, `platform-rehearsal.json` | Original private snapshot metadata and recovery evidence; may identify users/tokens but contain no plaintext PIN/private-key values |
| `witness-state.age` | Consistent checkpoint database plus the original witness signing seed, writer/observer service keys and identity files, inside age encryption |
| `witness-config.age` | Private witness/client/collector configuration and TLS issuer/server material, inside age encryption; contains service credentials, not the age recovery identity |
| `witness-observer-checkpoint.json` | Fresh signed genesis checkpoint, verified against the original public pin |
| `recipient.txt`, `versions.json` | Public recipient, snapshot engine/schema/OS/architecture/recovery-point data and pinned software-image identities |
| `software/` | Matching server/client/witness images, source snapshot, standalone verifier and pinned macOS ARM64 age tools |
| `README.md`, `inventory.json` | Portable instructions and exact file hashes/sizes |

The source archive is a **dated snapshot**, not a claim that changes after its backup point are recoverable. Source and recovered service require compatible engine, database schema, OS and architecture. This kit is not a self-contained offline OS installer: Docker runtime/Desktop, kind, kubectl, **Python 3.11 or later**, a compatible kind node image and the host OS remain prerequisites. The recorded software includes Linux ARM64 lab images and macOS ARM64 age binaries. Avoid loading an old `:local` tag over a working image silently; use a separate recovery host or inspect/preserve existing tags and IDs first.

## Consistent preparation without service downtime

The local preparation retains the existing platform ciphertext and its separately trusted receipt, rather than stopping the HSM to create another snapshot during this step. Its original isolated-recovery evidence remains attached.

The witness capture uses a short-lived restricted helper on the existing witness node, mounting **only the witness PVC read-only**. SQLite's [online backup API](https://www.sqlite.org/backup.html) creates a consistent database snapshot; it is not a copy of a live database/WAL pair. The helper checks database integrity/identity/genesis and derives the signing public key through the established cryptography library to match the original pin. It streams the explicit file set directly into maintained [age v1.3.2](https://github.com/FiloSottile/age/tree/v1.3.2) encryption. Private TLS/service files are likewise streamed into encryption without new plaintext host staging. The existing age public recipient is reused; no live identity/key/PIN/credential is rotated. Secret/plaintext bytes are not returned to chat or logs.

The original HSM and witness pods stay running. Fresh signed heads before/after capture remain genesis sequence **0**, the original witness identity/database remains in place, and the exact helper pod is removed. Config/profile custody attestations remain unchanged. Local same-owner copying models custody separation; it does not establish independent witness administration.

## Freeze a trusted inventory

`inventory.json` names every payload file with its exact size and SHA-256. Its own expected digest is retained **outside** the payload directory, in the private handoff's `expected-inventory.sha256` file. Save that record with Drive B or another authenticated independent record. Do not learn the expected digest solely from an untrusted file next to the payload.

The existing format-1 backup receipt is not a digital signature. An attacker with the public age recipient can create a different encrypted archive; replacing both a payload and an untrusted companion receipt defeats a same-folder comparison. The independently trusted inventory digest anchors the copied archive, receipts and verifier/software together.

Once copying begins, treat the prepared set as immutable. If any file is deliberately changed, prepare a new inventory and separately retain its new trusted digest before using the new set. Never replace the trusted digest merely to silence a mismatch.

## Copy only after destination approval

Select two actual encrypted drive mount paths, confirm they are different physical devices, and create **new** private run directories. Copy the complete payload folder to Drive A. Copy the existing recovery identity and trusted digest record to Drive B with owner-only permissions. Keep the identity outside the payload directory. Do not copy the entire private handoff parent blindly or export unrelated credential/PIN files.

The private handoff includes guarded macOS commands (`mkdir` without overwrite, `ditto` for the payload and `install -m 600` for the identity/digest). They are instructions, not evidence a transfer occurred. No off-device destination was configured or written by preparation.

After copying, safely eject/reconnect those drives when they are not in use by other work, unlock both and repeat checks. Prefer a compatible recovery host that has not cached their passwords. The owner enters unlock passphrases through the approved local process and never shares them in chat. Different path names or filesystem device IDs alone cannot establish physical independence or encryption.

## Verify exact files first

Use a trusted checkout verifier. If using a copied script/tool instead, authenticate it through the independently trusted inventory/checksum before executing it; a modified script cannot establish its own trust.

```sh
TRUSTED_SHA="$(cat "$DRIVE_B_RUN/expected-inventory.sha256")"
python3 scripts/verify_custody.py \
  --payload-dir "$DRIVE_A_RUN/payload" \
  --expected-inventory-sha256 "$TRUSTED_SHA"
```

Expected: `verdict: PASS`, all files counted, and `decryption_authenticated: false` because no identity has been supplied. Extra/missing files, unsafe names, symlinks, size/hash changes, duplicate entries and inventory replacement reject. An accidentally copied recovery key in Drive A's payload directory is an error, not an accepted backup improvement.

## Authenticate all encrypted payloads

Only after the previous step authenticated the copied tools, use the copied age executable or another independently trusted age installation:

```sh
python3 scripts/verify_custody.py \
  --payload-dir "$DRIVE_A_RUN/payload" \
  --expected-inventory-sha256 "$TRUSTED_SHA" \
  --identity-file "$DRIVE_B_RUN/recovery.agekey" \
  --age "$DRIVE_A_RUN/payload/software/age"
"$DRIVE_A_RUN/payload/software/age-keygen" -y "$DRIVE_B_RUN/recovery.agekey" \
  | cmp -s - "$DRIVE_A_RUN/payload/recipient.txt"
```

Expected: `decryption_authenticated: true` and a zero public-recipient comparison exit. The maintained age tool consumes the existing identity internally, decrypts every encrypted payload fully and discards plaintext to the null sink. The checker never prints identity contents, extracts into a live store, rotates a secret or contacts/mutates the lab. Wrong identities and corrupt ciphertext reject. `off_device_custody_confirmed` deliberately remains false: cryptographic/byte checks cannot prove drive encryption, physical storage, independent unlock access or actual cold recovery.

These archives use the existing **X25519** age recipient. Native ML-DSA/ML-KEM availability does not turn this kit into a hybrid/PQC backup. Keys/PINs and recovery identity are preserved rather than rotated to another scheme during custody preparation.

## Prove copied-media recovery before accepting custody

Use the copied `platform.age`, copied `backup.json` and copied Drive B identity in the [cold-recovery procedure](platform-recovery.html#operator-rehearse-cold-recovery). Use a fresh private kubeconfig/cluster and a new `hsm-recovery-*` namespace/PVC. Keep the source volume, saved profile and default context unchanged. Match the recorded engine/schema/OS/architecture and inspect software-image identities before loading aliases on a working host.

Verify new recovery login, rejection of archived access **only on the recovered copy**, initialized token inventory/attributes and a known protected-key operation with its existing PIN. Then verify the original source still operates in local mode and remove only the rehearsal resources. Full-platform recovery deliberately revokes archived management credentials and issues fresh limited administrator access; copied credentials are not a revocation bypass. Token PIN state comes from the snapshot, and existing PIN knowledge remains separately required.

The witness snapshot currently has genesis-only history and was checked for key/DB identity consistency plus authenticated encryption. The [isolated witness recovery profile](witness-recovery.html) separately checks a service restored from the retained local ciphertext. A service restored from actual off-device copies remains unqualified until those drives are available. Do not start a competing production writer, reset its identity, or run strict witnessed restoration against the original live witness as a parallel test: successful strict recovery can fence an older store. Witness signing identity and complete checkpoint DB must be preserved together, with independently retained observer checkpoints.

## After enrollment, refresh the recovery contract

The current format-1 local-audit kit is **pre-enrollment safety evidence**. It is not the complete future witnessed disaster-recovery set. Before the real enrollment window, refresh the source backup/boundary when required by intervening key/PIN/policy/authority/version changes.

After binding, create a compatible format-2 encrypted platform archive with its witnessed ciphertext-publication record, original witness recovery material and complete externally retained journal through a fresh head. Keep later witness/checkpoint and event-body custody current. An empty staged collector directory supplies no future history; hashes cannot reconstruct missing bodies or later key/PIN changes. Async copying is not zero-loss replication.

## Recorded preparation and remaining gates

On November 21, 2026 (America/New_York), the [sanitized preparation receipt](assets/offdevice-custody-preparation.json) records five passing groups: retained encrypted snapshot/receipts, read-only consistent witness capture, encrypted TLS/service configuration, pinned software export and complete local hash/age-authentication checks. Fourteen files plus the inventory were prepared, about **316 MB**. All three encrypted payloads authenticated with the existing identity, while plaintext was discarded and the identity stayed outside the set. HSM/witness pod identity/configuration and working source token/authority/policy/PIN-reminder basis were preserved; the helper was cleaned. No external transfer or custody attestation occurred.

The [real age verifier receipt](assets/custody-verifier-qualification.json) records four synthetic groups: correct-key authentication, wrong-key rejection, corrupted-ciphertext rejection even with a deliberately updated synthetic inventory, and rejection of a replaced companion inventory against the trusted digest. Unit tests additionally cover duplicate/traversal/symlink/extra-secret cases and plaintext-discard/separation behavior. The separate [isolated witness recovery qualification](witness-recovery.html) covers restored-service behavior using local retained ciphertext. It is not a copied-drive recovery rehearsal.

Remain unconfirmed: exact approved drive destinations, physical/encryption/unlock custody, relevant User/SO PIN-record access, copied-media verification after reconnect, cold recovery from those copies, and ongoing witnessed recovery material after enrollment. At the recorded preparation time the former source was local, keys/PINs were unchanged and enrollment was blocked. The recovered current lab is also local-audit, but its PVC and accepted archive are different. No preparation command flips `custody.reviewed` or `off_device_confirmed` merely because files exist or hashes match.


The separate [original TLS/service recovery profile](tls-config-recovery.html) now records isolated local restoration of original issuer/server material and service configuration. It preserves the frozen pack and does not confirm the still-deferred drive copy/unlock/recovery tests or activate the working lab.
