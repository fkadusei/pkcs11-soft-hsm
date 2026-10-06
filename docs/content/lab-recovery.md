Blurb: Recover a deliberately destroyed lab key and verify that its identity, protections, and cryptographic behavior survive.

## Prerequisites

Use a disposable token, a security-officer management identity, its user PIN, and an age recovery identity kept outside the token-store volume. Follow [the recovery runbook](recovery.html) to generate the identity and record the public recipient.

## Establish the baseline

Generate a persistent RSA key in **Tokens & keys** with label `recovery-proof`. Record the token serial and generated stable ID. Inspect the public/private objects and confirm the private object is sensitive and non-extractable.

Perform a signing operation and verify its result independently. Retain the public key so a post-restore signature can be verified against the same public identity.

## Back up and remove the disposable key

Create and download an encrypted backup. Confirm the private recovery identity is available separately. Then use the console's destruction workflow to remove only the recorded disposable key ID.

**Expected:** both objects of the pair disappear from the authenticated inventory. This destruction is irreversible through the normal key interface; the recovery exercise depends on the verified archive.

## Test a damaged archive

The automated qualification suite changes the encrypted archive and submits it for restore. The service must reject it before replacing live state. Confirm the destroyed key remains absent afterward: an error message alone does not prove that state stayed intact.

## Restore and prove recovery

Submit the original archive, recovery identity, and RESTORE confirmation. Reconnect applications and rediscover the token. The stable key ID should be present with the same private-object protections.

Sign a new message with the recovered private key. Verify it outside the module with the retained public key. This final check is what turns a directory copy into a recovery proof.

## Automated evidence

```sh
make qualify
```

The qualification report records the encrypted-restore group along with corruption rejection. The test uses generated disposable credentials and tokens, streams management authority without printing it, and keeps the private recovery identity in a temporary directory outside the engine store.

## Cleanup

Keep the validated recovery artifact and identity according to your exercise retention policy. Destroy any leftover disposable key only after you have captured the recovery evidence. Preserve current management identities and the audit history rather than replacing them with old copies.
