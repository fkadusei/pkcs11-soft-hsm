Blurb: Build the images, deploy to local Kubernetes, and open the console without changing other namespaces.

## Prerequisites

Use a ready local Kubernetes cluster, Docker, `kubectl`, and `kind` when the cluster is kind-based. The project supports automatic local image loading for `kind-*` and `docker-desktop` contexts. The images build for the host architecture; ARM64 is the current local qualification target.

Check the destination before deployment:

```sh
kubectl config current-context
kubectl get nodes
```

The deployment uses the dedicated `hsm-lab` namespace, one replica, and a 1 GiB ReadWriteOnce persistent-volume claim. Your cluster must provide a default storage class. Nothing in the start command installs or reconfigures Kubernetes itself.

## Build and deploy

From the repository root:

```sh
make images
make deploy
```

**Expected result:** the server and client images build, kind receives the images when applicable, and the deployment reports a successful rollout. Initial builds download dependencies and compile the checksum-pinned SoftHSM source. Keep the build log if diagnosing a download or compiler failure.

```sh
kubectl -n hsm-lab get pods
kubectl -n hsm-lab get pvc
```

The pod should show **2/2 Running** and the claim should be **Bound**.

## Open the local console

```sh
make start
```

Open [the console](http://localhost:8084/) or [these guides](http://localhost:8084/docs/). The start command runs a detached supervisor, so you can close the terminal. It reconnects after a dropped port forward or pod replacement. Port forwarding binds only to `127.0.0.1`; the Kubernetes service remains ClusterIP.

After reboot, start Docker Desktop and run `make start` again. The saved cluster context is reused even if kubectl's active context changed. See [start, stop, and status](lifecycle.html) for recovery and [diagnosis](observability.html) for logs, events, audit, metrics, and support bundles.

Opening `web/index.html` directly from Finder or a `file://` address cannot load the React console. Use the HTTP console link above. For offline documentation, open `docs/site/index.html` from the project folder; its pages, search, and diagrams work without the service.

Retrieve your bootstrap management credential in your own terminal:

```sh
kubectl -n hsm-lab exec deployment/hsm-lab -c hsm -- cat /data/bootstrap-admin.key
```

Paste it into the console's **Management credential** field. Treat the output as a credential. The service stores a hash for authentication and keeps the bootstrap file private in the HSM volume. Create separate identities for operators and auditors rather than sharing the administrator credential.

## Make a first token

Open **Tokens & keys → Provision a token**. Choose a label such as `development-signing`, an SO PIN, and a different user PIN, each at least eight characters. Store the PINs outside the lab's source tree.

**Expected result:** an initialized token appears with a serial. Initialization restarts the gateway so clients rediscover the token. Existing sessions must reconnect.

Continue with [your first signature](lab-signing.html).

## Run reproducible qualification

```sh
make qualify
```

This creates disposable qualification tokens, exercises real cryptography and recovery, and writes `outputs/qualification.json`. It requires the bootstrap administrator credential inside the server container, which the script streams directly to the client without printing it. Run it in the lab, not against important keys.

## Stop without deleting keys

Stop the website and workload while preserving the claim:

```sh
make stop
```

Return with `make start`. To stop only the website connection, use `./scripts/stop-local.sh --website-only`. The foreground `make serve` command is still available as an alternative; keep its terminal open and stop it with Ctrl-C. Deleting the namespace or persistent-volume claim can delete the token store; none of the lifecycle commands deletes either one.
