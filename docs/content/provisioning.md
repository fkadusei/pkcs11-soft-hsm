Blurb: Initialize a token and allocate management and token authority without sharing the administrator's credential.

## Establish management identities

Sign in with the bootstrap credential, open **People & roles**, and create an operator and an auditor. Save each returned credential to its own private file. The service stores only its authentication hash; credentials are shown once when created.

Use the CLI for scripted administration:

```sh
go build -o bin/hsmctl ./cmd/hsmctl
bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/admin.key identities
```

Create an identity with a JSON body supplied through stdin or a private file:

```sh
printf '%s' '{"name":"developer-one","role":"operator"}' |
  bin/hsmctl --url http://127.0.0.1:8084 --token-file /private/path/admin.key \
  request POST /api/v1/identities -
```

The response contains a new credential. Run this command in your own terminal and save that value securely. Do not send its output to general application logs.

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
