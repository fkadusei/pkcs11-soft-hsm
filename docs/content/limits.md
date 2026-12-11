Blurb: The protections this software enforces, the people it trusts, and the claims it does not make.

## A useful application boundary

Ordinary client containers load a forwarding module. They do not mount the engine library, token volume, or private policy socket. Gateway calls must receive policy authorization and durable audit acknowledgement before their result is returned.

That arrangement supports meaningful integration and operator tests. It prevents the lab's ordinary application path from simply skipping the management policies.

## A different physical boundary

The host operating system owns memory, storage, scheduling, and process privileges. Its administrator can inspect or alter software that would be physically isolated inside a hardware HSM. The Kubernetes and Docker administrators can also change mounts, images, or commands.

Treat those administrators as trusted. Encrypting a file store does not remove them from the trust boundary while the engine is running.

## What is not reproduced

There is no physical tamper enclosure, independent hardware entropy source, protected PIN-entry device, hardware attestation, certified cryptographic module boundary, or guarantee of forensic zeroization. Deleting objects or resetting a token does not erase snapshots, backups, filesystem remnants, or host memory.

Audit records are durable local evidence. They are not immutable to the database owner. The application labels a interrupted operation **unresolved** because an absent completion does not prove the engine failed to execute it.

## Parameter and interoperability limits

The pinned engine limits RSA-OAEP to SHA-1/MGF1-SHA1 and an empty label. The lab documents this compatibility profile; it does not advertise SHA-256 OAEP support. Raw RSA and ECDSA mechanisms require the application to supply the correct encoding or digest. Mechanism allowlists cannot infer the meaning of arbitrary bytes.

The first deployment is single-instance and uses a private Unix socket within a pod. Multiple replicas sharing token files would not create a qualified cluster. Native macOS library loading, Windows installation, shared network access and quorum remain future work. PQC uses the bounded profiles described in [the PQC guide](pqc.html).

## Kubernetes-specific limits

The manifest includes a default-deny NetworkPolicy, but enforcement depends on the cluster's CNI. A manifest existing is not evidence of CNI enforcement. The qualified filesystem/socket isolation is separate from that network policy. Port forwarding is the intended local access path.

## How to use the lab responsibly

Use disposable learning keys. Capture acceptance evidence for the application behavior you need. When moving to hardware, qualify the target product, generate new non-extractable keys there, and follow its provisioning and recovery procedures.

## Limits retained while improvements are planned

The default working lab uses local management roles, token PINs and gateway policy. Opt-in [P1 partitions](partitions.html) and [P2 sign-only permissions](key-permissions.html) have tested experimental implementations on fresh private storage, including bounded load/failure profiles. Their adoption, broader permission coverage and production promotion require separate gates. The [witnessed-audit profile](witnessed-audit.html) and [unpartitioned enrollment/recovery](audit-adoption.html) have bounded local evidence, with independent remote ownership and production adoption still gated. Quorum, qualified external HSM server access and replication remain planned in the [roadmap](roadmap.html). The [FIPS readiness assessment](fips-readiness.html) records an unvalidated current status and a proposed Level 1 software-module target.
## Stateful signature limits

The opt-in [LMS/XMSS contract](stateful-signatures.html) supports HSS level-1 SHA256-M32-H5-W8 (32 signatures) and XMSS-SHA2_10_256 (1024 signatures), with messages up to 1 MiB. Keys are persistent, protected and immutable; only single-part signing/verification is supported. Reservations lost to uncertain failures reduce remaining capacity. Additional parameter sets, P1/P2 combinations and authority resurrection are unsupported. Bounded concurrent qualification is not a sustained-load or availability claim.
