Blurb: Know what health proves, inspect audit failures, and upgrade a single-instance lab without losing recovery state.

## Day-to-day checks

```sh
make status
make logs
make events
make resources
make audit
```

`/healthz` checks the gateway process and socket. It is a readiness signal, not proof that every token and mechanism works. Status exposes active exercises; use a qualified cryptographic probe for an application-level health check.

The lifecycle helpers always use the saved context. Run `make start` after a reboot to resume the deployment and restore its laptop-side connection. Run `make stop` to stop only this lab while retaining the persistent store. Detailed options are in the [lifecycle runbook](lifecycle.html) and [diagnosis guide](observability.html).

## Audit investigation

Find the function, token serial, actor, mechanism, status, and return code. Application actors refer to server-side process contexts. Management actors include the actual principal and role.

An **intent** may still be in flight. An **unresolved** record needs investigation because it can represent an operation whose result was lost. Check the object's durable ID and application result before retrying a mutation. A process restart changes unfinished intents to unresolved.

The API returns the latest 250 audit records. Preserve the database and qualification artifacts when investigating longer windows. The service does not claim external log immutability or complete human attribution for shared token PINs.

## Exercise controls

Only a management administrator changes latency, unavailability, session limits, or simulated audit outage. An audit-outage exercise blocks gateway operations while leaving the management recovery channel available. A real SQLite audit failure also blocks authorized operations that cannot persist an intent.

Reset with the console or send this body to `PUT /api/v1/exercises`:

```json
{"latency_ms":0,"unavailable":false,"session_limit":0,"audit_unavailable":false}
```

Do not leave fault controls enabled unintentionally. A session cap of zero disables the simulated limit.

## Upgrade procedure

1. Record current image IDs, engine version, configuration, and validation report.
2. Create an encrypted backup and verify access to its separate recovery identity.
3. Build and load the replacement images into the local cluster.
4. Apply the manifests and perform a Recreate rollout in `hsm-lab`.
5. Verify pod/PVC readiness, token discovery, and the relevant application acceptance checks.
6. Reconnect applications, confirm key IDs and attributes, and retain rollback evidence.

Never run old and new engine instances against the same file store to approximate an upgrade. The versioned restore format identifies an exact supported profile. The PQC build accepts its own profile and original 2.7.0 archives for forward recovery; it rejects unknown profiles. Old images cannot restore new PQC archives. Follow [PQC operations](pqc-operations.html).

## When a pod is pending or restarting

Inspect events and logs before changing state:

```sh
make diagnose
./scripts/events-local.sh
./scripts/logs-local.sh --previous
```

Typical causes include missing local images, an unbound claim, an incomplete restore activation, or a failed gateway start. Keep the token volume intact while diagnosing them.

## Future rollout boundaries

The [planned milestones](roadmap.html#proposed-milestone-sequence) must be developed and qualified away from the working store. Future exposure or failover needs its own approved configuration, preserved authority/audit state, maintenance/reconnection expectations and rollback. Do not turn the current Recreate/file-store deployment into a cluster by changing only replica counts.
