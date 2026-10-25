Blurb: A working cryptographic lab, a clear learning path, and evidence you can inspect.

<span class="status">IMPLEMENTED · CLASSICAL FOUNDATION</span>

**HSM Lab** helps developers and operators practice with the interface and workflows of a hardware security module before they have the hardware. Applications perform real cryptography through PKCS#11. Operators provision tokens, enforce policy, investigate audit records, and rehearse recovery.

You can start without knowing the vocabulary. A **key** is the secret or public value used in a cryptographic operation. A **token** is the logical place that holds keys and other objects. A **session** is an application's temporary connection to that token. These distinctions become concrete in the first lab.

<div class="path-cards"><section class="path-card"><small>FOR DEVELOPERS</small><h2>Build your first integration</h2><p>Start a session, create a key, sign a message, and verify the result independently.</p><a href="developer.html">Follow the developer path →</a></section><section class="path-card"><small>FOR OPERATORS</small><h2>Learn the operating model</h2><p>Initialize a token, separate privileges, review evidence, and prove a backup can recover a key.</p><a href="operator.html">Follow the operator path →</a></section></div>

## What runs in this lab

The primary deployment is your local **Kubernetes** cluster. A pod contains an HSM service and a client sidecar. The client loads an ordinary PKCS#11 module and sends calls over a private Unix socket. A policy gateway checks each engine operation before SoftHSM and OpenSSL perform it.

<figure><img class="diagram" src="assets/architecture.svg" alt="Client applications forward PKCS11 through a private socket to the policy gateway, which consults policy and audit and delegates cryptography to SoftHSM"><figcaption>Only the HSM container mounts the token-store volume.</figcaption></figure>

## Choose a starting point

| Your goal | Start here | Success looks like |
|---|---|---|
| Join a lab someone already runs | [Join an existing lab](join-existing-lab.html) | Individual access and a verified first operation |
| Run the lab | [Quickstart](quickstart.html) | A ready Kubernetes pod and a reachable console |
| Write application code | [Developer guide](developer.html) | An independently verified signature |
| Operate key custody | [Operator guide](operator.html) | A recoverable token with traceable operations |
| Assess implementation claims | [Verification](verification.html) | Commands, results, and explicit remaining limits |
| Understand the planned HSM improvements | [HSM evolution plan](hsm-evolution.html) | Current behavior, future controls and migration gates stay distinct |
| Prepare for hardware | [Migration checklist](migration.html) | Qualified target mechanisms and newly generated hardware keys |

## Read the status labels literally

**Implemented** means code exists. **Tested** means a named check passed in a recorded environment. **Simulated** means a software model teaches a behavior. **Planned** means the capability is not delivered yet. A simulation can be tested while still providing a different security boundary from hardware.

This lab cannot supply physical tamper resistance or isolation from a compromised host. See [the software boundary](limits.html) before using its results to make deployment decisions.

## Documentation that travels with the project

These pages are generated from the Markdown in `docs/content`. Navigation, search, diagrams, and syntax highlighting work offline. The build checks links, anchors, generated pages, and the search index for drift. Read the pages in order or use search to find a command, concept, or error code.
