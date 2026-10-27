Blurb: The important choices, the alternatives they leave open, and the costs each one creates.

## ADR 001 · Reuse the engine

Use checksum-pinned SoftHSM and OpenSSL rather than implementing cryptographic primitives. This gives the lab real PKCS#11 object semantics and cryptographic results. It also inherits engine parameter limits, including the OAEP profile documented in the mechanism matrix.

The project adds policy and training behavior around the engine. It does not present upstream engine support as complete hardware-HSM parity.

## ADR 002 · Enforce on the application path

Applications use a forwarding module and cannot mount the backend store. The C gateway owns the exposed legacy function table and asks the local control service for policy and audit acknowledgement. A management-only web UI would not enforce rules on applications that loaded the engine directly.

The cost is native wrapper, ABI, session, and transport qualification. The benefit is a policy boundary that ordinary lab clients actually encounter.

## ADR 003 · Kubernetes is the primary deployment

The user selected their existing local Kubernetes cluster. A single pod groups the HSM and client sidecar around a Unix socket, while storage mounts remain separate. The namespace, claim, restricted container settings, and port-forward workflow are explicit manifests.

Kubernetes does not turn the single file store into replicated HSM storage. Shared network clients, native host modules, and high availability remain later work.

## ADR 004 · Patch only the transport gap

The pinned p11-kit RPC serializer table omits the two AES wrapping mechanisms, so the ordinary transport filters them out. The build adds those mechanisms to its existing byte-array parameter serializer on both sides. It preserves optional parameters and leaves cryptography in SoftHSM/OpenSSL.

The patch script refuses unexpected source layout or a duplicate addition. The source archive is checksum-pinned. Actual wrap/unwrap and protected-key rejection checks are required before calling the feature qualified. This compatibility patch must be reevaluated on a transport upgrade.

## ADR 005 · Keep backup authority separate

Use age's maintained X25519 encryption library. The operator supplies the public recipient for backup and a separately held private identity for restore. The archive excludes current management credentials and audit history.

The service quiesces the gateway and validates authenticated contents in staging. The operator still owns archive provenance, offsite storage, retention, and the recovery identity. Encryption to a public recipient does not prove who produced an archive.

## ADR 006 · Publish evidence beside explanation

The documentation is generated from Markdown into offline HTML with its search index and local assets. Build checks catch link and output drift. Developer and operator guides share the same architecture, limits, and evidence pages.

Progress acknowledgements are distinct from qualification results. A user clicking “completed” is not evidence that a feature or control passed.

## PQC requires a pinned development engine

The 2.7.0 release tag lacks ML-KEM/ML-DSA. Pin upstream engine revision 9ad87341 and p11-kit revision b4e0b5ac, including its pkcs11-json build submodule, with archive checksums. Explicit configure flags prevent silently compiling without PQC. Retain legacy clients and expose a gateway-owned 3.2 subset for KEM. Preserve stored policy decisions; availability is not automatic authorization. Qualify recovery of new keys and forward restore of old archives before activating the new build. The KEM profile preserves 32-byte generic secrets; application protocols supply the appropriate KDF.

The transport patch also preserves unexpected KEM/key-generation parameter bytes. Upstream classified these as parameterless and dropped supplied parameters; preserving them lets the enforced gateway reject malformed requests instead of executing a normalized request. Both endpoints use the same patch.

## Save before credential replacement

Use staged credential issuance with a 15-minute activation window, default 90-day lifetime and generation-bound browser sessions. The CLI writes an exclusive private credential file and non-secret activation ticket before activation; an uncertain response can be resumed with the same proof. Existing installations retain current credentials until an explicit lifecycle action. Recovery replaces credentials without changing token PINs, keys or role. Offline recovery shares the daemon's data lock and remains restricted to trusted host/cluster operators. Browser downloads cannot guarantee owner-only permissions, so guided console onboarding delegates saving to the CLI.

## Proposed direction · preserve and strengthen the lab

**Status: planning; implementation design not approved or delivered.** Prefer enforced partitions and registered application workers, retaining dedicated instances as an interim option and a principal-aware broker as a larger alternative. The [evolution plan](hsm-evolution.html) records the admission/key-identity feasibility gates and privilege constraints; do not treat a proposed component as deployed.

Secure external-system access is a product goal, with separate management and cryptographic contracts. Preserve loopback by default. Harden and qualify an external management deployment; decide independently whether native crypto transport or optional narrow HTTPS crypto operations meet the application requirements. Existing OpenAPI stays an inventory of current routes.

Adopt incrementally: test in disposable state, preserve the working store as restricted legacy state during approved migration, retain current authority/audit/lockout/reminder data, and define rollback before expansion. Each milestone includes synchronized guides, labs, diagrams, limits and evidence. No current keys, PINs, credentials, permissions or listener bindings are changed by this planning decision.


## P2: immutable store binding and fail-closed signing

The current backend does not implement standard `CKA_UNIQUE_ID`. P2 binds server-owned logical identities to read-only store-assigned file-object references through an explicit vendor extension. Mutable `CKA_ID`/labels and persisted handles are never authority. Fresh-store-only provisioning avoids unsafe enrollment; non-signing lifecycle operations are denied and retirement preserves objects. Full cold recovery keeps registry and objects together and revokes historical grants. See [the P2 guide](key-permissions.html).
