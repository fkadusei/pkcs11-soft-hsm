Blurb: Rehearse lockout, unavailability, latency, audit failure, and session pressure with a deterministic reset.

## Prepare a disposable client

Use an administrator for exercise controls and an ordinary token user for the application. Open the status page and audit trail before introducing a fault. Do not use the same token for unrelated learning work while a lockout drill is active.

## PIN lockout

Attempt an incorrect PIN up to the configured limit, which defaults to five. After the limit, a correct user PIN should receive `CKR_PIN_LOCKED` (`0xA4`). Restart the gateway and try the correct PIN again: it should remain locked because the retry counter is persistent.

Recover through the security-officer workflow with the correct SO PIN and a replacement user PIN. Verify normal login afterward. A new client process does not erase the counter.

## Token unavailable

Enable **Token unavailable**. A cryptographic request from an already initialized client should fail with the token-unavailable code. A new connection can instead encounter a transport initialization error. Both must fail without producing a cryptographic result.

Reset availability, reconnect, and verify an ordinary operation.

## Session pressure and latency

Set a small session limit and try to exceed it. The application should close or back off according to its pool strategy. Set a known latency and measure the operation's response time. A retry loop that ignores resource exhaustion can make the failure worse.

## Audit outage

Enable **Audit outage**. Gateway operations must fail closed. Use the separate management channel to reset the exercise. The database remains available for control and evidence; this drill models an unavailable audit dependency rather than corrupting the SQLite database.

## Reset every control

Use **Reset exercises**, or send:

```json
{"latency_ms":0,"unavailable":false,"session_limit":0,"audit_unavailable":false}
```

Restart the gateway when testing reconnection behavior. Check the status response, rediscover the token, and complete a known signing operation. Record the injected condition, return code, application recovery behavior, and reset evidence.


## Stateful signature profile

The [LMS/XMSS guide](stateful-signatures.html) describes the opt-in unpartitioned witnessed profile, private native index reservations, finite budgets, protected token keys and strict complete-journal recovery against the surviving current original authority. Default local-audit stores remain unchanged. Restoring an old source together with an old authority is not permission to reuse one-time signing state; authority loss blocks old-key admission and requires replacement. P1/P2 combinations, additional parameter sets and writable witness resurrection remain unqualified.
