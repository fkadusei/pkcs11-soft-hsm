Blurb: Initialize a token and allocate management and token authority without sharing the administrator's credential.

Already have an administrator running the service? Follow [Join an existing lab](join-existing-lab.html) for access approval, roles, credential delivery, connection setup and your first verified operation.

## Establish management identities

Use [guided onboarding](onboarding.html) to establish individual administrators and create operators and auditors with `hsmctl credential onboard`. The CLI writes verified private files before activating credentials. The console's **Access & onboarding** page shows roles, expiry and generation without displaying one-time credentials.

[Credential lifecycle](credentials.html) covers secure saving, rotation and expiry. [Management recovery](credential-recovery.html) covers lost, expired or revoked credentials. Management authority remains separate from PKCS#11 SO/user PINs.

## Initialize the token

Use **Tokens & keys → Provision a token**. Supply a unique label, SO PIN, and user PIN. Both PINs must be at least eight bytes. Choose different values and keep their purposes separate.

The management API calls `C_InitToken`, authenticates the SO, and calls `C_InitPIN` through the policy module. The gateway then restarts to refresh discovery. Record the returned token serial; it is more reliable than a slot number.

## Normal PIN change

An operator provides the current user PIN and a new PIN. The service authenticates before changing it. Applications that store the old PIN must update their secret source and reconnect appropriately.

## Lockout and SO recovery

The default retry limit is five incorrect attempts. The counter persists in SQLite across gateway and service restarts. Independent client processes share this counter; opening another application is not an unlock method.

A security officer uses **Recover user PIN**, supplies the SO PIN, and sets a replacement user PIN. The counter is cleared only after the engine accepts the initialization. A correct SO PIN is still required; management privilege alone does not reconstruct it.

## Token reset

`POST /api/v1/tokens/{serial}/reset` reinitializes the token and destroys its existing objects. It requires security authority, the correct SO PIN, replacement PINs, and confirmation equal to the token serial. Practice this only on a disposable token with a verified backup.

## Rotation reminders

Use [PIN and credential reminders](reminders.html) for a personal 30-day rotation schedule, seven-day warnings, console notices and an optional Codex desktop check. Reminders store dates, not PINs, and never change secrets automatically. Unknown PIN dates remain explicitly unknown.

## Planned identity and ownership controls

Management roles remain lab-wide today and do not implement per-key ownership or authenticate each native application. The [planned partition/key model](hsm-evolution.html) must enforce membership, object identity and operation scope at management and native boundaries. Until qualified, keep separate client/PIN/Kubernetes approvals and use isolated lab instances when stronger participant separation is required.
