Blurb: Track token user-PIN and management-credential rotation dates without retaining PINs or changing secrets automatically.

## What reminders cover

**Implemented:** a personal **Reminders** console page, upcoming/due notices across the console, authenticated reminder metadata, and a local notification checker. The default cadence is **30 days**, with **seven days of advance warning**. Each user controls their own preferences. Auditors can track their management credential; token user-PIN reminders require an operating role.

Management credentials and token user PINs are separate. A reminder is advice, not forced PIN expiry, automatic rotation, or a delivery guarantee. The service stores token selectors, timestamps and preferences—never a PIN or a PIN hash for this feature. Existing credentials, token PINs, keys and policy do not change when reminders are enabled.

## Enable console reminders

Sign in and open **Reminders**. Enable your preferences, include your management credential, set the interval to 30 days and advance warning to seven days, and save. Select the initialized tokens whose normal-user PINs you manage. Do not select another participant's token just because you can see it in the shared inventory.

For a PIN with no known change date, tracking starts when you add it. The first reminder is scheduled one interval later, and the source remains **previous change date unknown**. An optional first due date lets you set an earlier or later review. This scheduling does not claim that a PIN was changed when tracking began.

A management credential with a recorded activation uses that date. Its next reminder is the earlier of activation plus your interval or its actual expiry. Legacy credentials with no reliable rotation date use the explicitly labelled tracking-start date. Pausing reminders preserves recorded dates.

Console notices refresh once per minute while signed in and on Refresh. A failed metadata read is shown as an error, not silently treated as no reminders.

## After changing a PIN or credential

Successful normal-user PIN changes and SO recovery of a user PIN through the management API record a timestamp and update reminders for that token. No PIN value is retained. A metadata persistence failure after an accepted engine change reports an uncertain outcome; inspect audit before attempting the change again.

Native PKCS#11 PIN changes outside the management API are not automatically observed. After a real external change, choose **Record external PIN change** and confirm that you already changed it. This records your report and labels it as user-reported; it does not change or independently verify the PIN. SO PIN rotation reminders are not part of this first version.

Management credential rotation is detected from its current generation and activation date. Follow [credential rotation](credentials.html#rotate-access), then reconfigure the saved credential path if it changed. A new generation gets a new reminder identity, so an old notification does not suppress its future alerts.

## Check reminders from the laptop

Use your [saved management profile](credentials.html#persist-the-management-credential-selection):

```sh
./scripts/labctl reminders --json
```

Expected: owner, context, namespace, schedule, sources and active alerts. A private metadata snapshot is saved under `.lab/`, bound to the context, namespace and credential-file reference. Unknown response fields are excluded. No credential value is cached.

A notification runner can emit each warning/due phase once:

```sh
./scripts/labctl reminders --notify --json
```

The first seven-day warning and the due phase each produce an alert. Repeating an unchanged check returns an empty `alerts` list. A changed rotation date/generation permits a new alert. The local attempt record says metadata was emitted to a runner; it does not prove an OS banner was delivered.

When the live API is unavailable, the checker can recompute due status from its last valid private snapshot and explicitly marks it **cached/stale**. It alerts once when refresh becomes unavailable. Cached dates can be wrong after a change made elsewhere; reconnect and refresh to reconcile them. Without any valid snapshot it fails visibly, rather than returning an empty success. This is a best-effort reminder, not a substitute for operational checks or recovery access.

## Desktop delivery through Codex

A user can ask Codex to schedule a daily check of the command above in this chat, typically at 9 AM in their local time zone. The scheduled check should report only newly returned warning/due alerts or a changed inability to check. An empty alert list needs no routine message. It must not read PIN files, print management credential files, change secrets, administer tokens, or start/stop the lab.

The lab API and console do not require Codex. This optional desktop delivery uses the Codex app's scheduler and notification settings; it is not a native notification daemon supplied by the HSM container. Keep the laptop awake and the desktop app running when local scheduled work is due. Visible alerts depend on app and macOS notification permissions. Review/cancel the schedule under **Scheduled**; disable console preferences separately if desired. See [official scheduled-task documentation](https://learn.chatgpt.com/docs/automations) and [notification settings](https://learn.chatgpt.com/docs/notifications).

### Unattended loopback access

A restricted Codex run may read the private credential successfully but be forbidden to connect to the loopback API. The checker labels this `source: cached`, `stale: true`, `refresh_error: local_connection_denied`. Other refresh failures use `metadata_unavailable`; live success has a null `refresh_error`. Neither cached state means the lab is necessarily stopped. No raw exception or secret is returned.

The configured personal heartbeat now requests approved execution for the exact absolute `scripts/labctl reminders --notify --json` invocation, including those fixed subcommand/flags. It retains the default sandbox for other work. Do not allow all `labctl` commands, disable authentication or switch the automation to full access. Command rules trust the selected script and checkout; review changes before extending a persistent allow rule. If approval is denied, report the checking-access failure instead of bypassing it. See [official command-rule guidance](https://learn.chatgpt.com/docs/agent-configuration/rules).

Verification: a restricted run identified denied loopback access; the exact approved invocation returned live metadata for all tracked reminders. Repeating it returned no duplicate alerts. This verifies the checker invocation and saved schedule configuration; the next scheduled wake and macOS banner delivery are separate observations.

No email, SMS, web-push service or third-party credential-delivery system is configured by this feature. Notifications contain date/type metadata, not secrets.

## API and verification

| Route | Purpose |
| --- | --- |
| `GET /api/v1/reminders` | Own preferences and computed schedule; any authenticated read role |
| `PUT /api/v1/reminders/preferences` | Own enable flags, interval and warning; no other owner can be supplied |
| `POST /api/v1/reminders/pins` | Track a normal-user PIN by token selector; operating role required |
| `DELETE /api/v1/reminders/pins/{serial}` | Stop tracking an owned PIN reminder |
| `POST /api/v1/reminders/pins/{serial}/confirm` | Metadata-only external-change report; literal `PIN_CHANGED` confirmation |

The PIN subscription endpoint validates selector syntax. Token existence and availability come from normal live inventory and are not inferred from a reminder record. Reminders persist alongside management metadata, so token-archive restore does not replace them; recheck dates and subscriptions after a restore because recovered token/PIN state may differ.

```sh
make check
python3 tests/qualify_reminders.py --context "$(cat .lab/kube-context)"
```

Qualification uses disposable identities/tokens and dates, tests real managed PIN-change/recovery timestamps, ownership/role denials, persistence, audit secrecy, and reminder computation. Host tests cover warning/due boundaries, cached failures, private file permissions and duplicate suppression. It does not rotate the working lab's PINs or credentials. See [the evidence register](verification.html#rotation-reminders).
