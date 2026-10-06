Blurb: Session ownership, token login, transient handles, and safe behavior when the module restarts.

## Initialize once per application

`C_Initialize` establishes the module's application context. Libraries may manage this call for you. If your binding does not, arrange initialization and finalization at application lifetime boundaries rather than around every request.

The gateway serializes its local wrapper state and relies on the underlying module for cryptographic state. It does not make arbitrary sharing of a single session between threads safe.

## Open the right session

Use a serial session and request read/write access when creating, modifying, or destroying token objects. A read-only session cannot perform every operation. Distinguish an authorization failure from a session-mode failure when troubleshooting.

```python
session = module.openSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION)
try:
    session.login(pin)
    # Find a key, initialize the operation, and execute it.
finally:
    session.closeSession()
```

The binding's cleanup behavior determines whether explicit logout is also needed. The examples perform both.

## Login state is application-scoped

Within one application, normal PKCS#11 login state is shared across that application's sessions for a token. Logging in on one session does not create a separate authenticated person for each other session. Across independent application processes, the lab isolates that state through separate server-side module contexts.

Do not share a user PIN with an auditor and expect a console role to prevent that PIN from authorizing an independent PKCS#11 client. Management roles and token authentication are separate authorities.

## Reconnect after maintenance

Gateway restart, token initialization, backup, and restore invalidate active sessions. Rediscover the token by serial or configured label, open a new session, and find the object again by stable ID. Do not reuse old handles or blindly retry a key-creation operation after an uncertain response.

## Concurrency strategy

Use a bounded session pool with one in-flight operation per borrowed session. Return the session only after the operation finishes or its failure has been handled. Rebuild the pool after device or transport errors. A session-limit exercise tests whether your application recovers instead of retrying indefinitely.
