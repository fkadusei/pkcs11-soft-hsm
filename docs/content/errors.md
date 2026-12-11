Blurb: Interpret the return code, preserve uncertainty, and recover without accidentally duplicating an operation.

## Common return codes

| Return code | Meaning in this lab | Next step |
|---|---|---|
| `CKR_PIN_INCORRECT` · `0xA0` | Token PIN did not authenticate | Check the selected token and role before another attempt |
| `CKR_PIN_LOCKED` · `0xA4` | Persistent retry limit reached | Follow authorized SO recovery |
| `CKR_ACTION_PROHIBITED` · `0x1B` | Gateway policy rejected the action | Inspect policy and management authority |
| `CKR_MECHANISM_INVALID` · `0x70` | Mechanism unavailable or disallowed | Rediscover capabilities; check transport and policy |
| `CKR_MECHANISM_PARAM_INVALID` · `0x71` | Mechanism parameters do not match its profile | Use the binding's typed parameter constructor |
| `CKR_DEVICE_ERROR` · `0x30` | Gateway, policy, or audit path failed | Reconnect and inspect audit before retrying mutations |
| `CKR_DEVICE_REMOVED` · `0x32` | Token-unavailable exercise | Restore availability and rebuild sessions |
| `CKR_SESSION_COUNT` · `0xB1` | Session-limit exercise reached its cap | Bound the pool and close sessions |
| `CKR_BUFFER_TOO_SMALL` · `0x150` | Supplied output storage is too small | Use the returned required length |
| `CKR_KEY_UNEXTRACTABLE` · `0x6A` | Key cannot be wrapped out | Use an explicitly extractable disposable key for that lab |

Some bindings return `None` for unavailable sensitive attributes rather than raising the raw return code. Test the actual attribute result and flags; do not treat absence of an exception as proof that material was exported.

## Buffer sizing is normal

PKCS#11 commonly uses a length query followed by an allocated-buffer call. The gateway preserves that contract, including `CKR_BUFFER_TOO_SMALL`. A length query must not accidentally consume a pending operation. Native ABI qualification covers discovery buffers and invalid handles.

## An uncertain response needs investigation

If the engine executes but the completion acknowledgement is lost, the client receives an error while the operation may have happened. The audit record remains unresolved. Repeating key creation, destruction, or another mutation immediately could duplicate or compound the operation.

Find the object by its stable ID or inspect the appropriate state before retrying. A network or device error is not a transactional rollback guarantee.

## Concurrent requests

Use one in-flight operation per session. Keep authentication and session-pool changes coordinated within the application. Across processes, lockout counters and policy live in the shared service rather than per-client memory.

## Troubleshooting sequence

Check pod readiness, gateway status, token serial, mechanism discovery, key-use attributes, and the relevant audit return code. Never diagnose a PKCS#11 failure by printing a PIN or private key value into a log.
## Stateful signature exhaustion

In the opt-in [LMS/XMSS profile](stateful-signatures.html), `CKR_KEY_EXHAUSTED` (`0x203`) means the key is exhausted or retired. Generate a replacement key/public identity; never reset its index. `CKR_DEVICE_ERROR` during authority access requires restoring the original trusted witness connection and investigating retained evidence. An uncertain operation may have consumed a leaf even when no signature was returned.
