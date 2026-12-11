Blurb: Move the integration pattern to hardware, generate new protected keys there, and requalify the target's actual behavior.

## What can carry over

Application structure, session cleanup, token discovery, mechanism selection, stable-ID lookup, and error handling can carry over. Configure the target vendor's PKCS#11 module rather than changing every application call.

The operator's conceptual skills also carry over: provisioning authority, key-use attributes, separate responsibilities, backups, audit investigation, and recovery evidence.

## What must be requalified

| Area | Target evidence |
|---|---|
| Module and architecture | Supported OS, library architecture, client SDK version, deployment model |
| Mechanisms | Discovery plus the exact hash, MGF, padding, curve, and wrapping parameters |
| Authentication | Vendor roles, protected authentication path, PIN/MFA behavior, and lockout recovery |
| Object semantics | Persistence, attribute restrictions, ID lookup, and label uniqueness assumptions |
| Concurrency | Session limits, pooling, process isolation, and documented thread-safety rules |
| Operations | Backup domain, quorum, failover, audit export, and recovery ceremonies |
| Physical assurances | Product certification and the security properties of the installed configuration |

## Generate new keys on hardware

A non-extractable simulator private key is not available for ordinary export. Generate its replacement inside the hardware HSM. Issue new certificate requests where appropriate, update application object IDs, and verify the new public identity and operation path.

If your real migration requires controlled transfer of an exportable key, follow both products' qualified wrapping/domain procedures. Do not assume an age-encrypted software-store archive is a hardware backup format.

## Repeat the complete workflow

Run the relevant language examples with the target module and token selection. Verify output outside the HSM, exercise the failure path, and ensure the application does not fall back to a software private key when the device is unavailable.

The existing lab's management API is not a universal HSM management standard. Replace its management procedures with the vendor's supported administration and recovery workflows.

## Retire the lab state

After migration evidence is accepted, remove disposable simulator keys and credentials according to the lab's retention policy. Keep the learning and qualification record separate from production key custody. Software object deletion still does not establish forensic zeroization.

## Incremental software evolution

The [preservation contract](hsm-evolution.html#preservation-and-migration-contract) keeps the existing store restricted during future partition adoption, begins new partitions empty and requires verified recovery and rollback. The current token archive does not include every management-state record. No protected key may be made extractable to simplify migration, and no hardware backend may silently fall back to software when unavailable. Target adapter, domain and client support remain separately qualified work.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
