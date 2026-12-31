# Syn

Syn issues short-lived credentials for Sleipnir. It grants routine Kubernetes read access automatically and asks the designated operator through a Telegram bot before issuing a maintenance credential.

The kubectl credential plugin runs `lofn token <SYN_URL>` on the workstation. Syn checks each request and each poll with Lofn at `/oauth/introspect`. It accepts active `instance` tokens for the configured tenant with the `syn` scope. Revoking a machine blocks new requests and collection immediately. Kubernetes credentials already issued remain usable until they expire.

## Build and check

```sh
go build -o syn ./cmd/syn
go vet ./...
go test -race ./...
```

Set `SYN_TEST_POSTGRES_URL` to a PostgreSQL 18 URL before running the tests. Use a disposable database where the test role can create schemas. Each test uses its own schema. The database tests fail if the variable is missing. The suite uses fake Lofn, Telegram and Kubernetes endpoints. It runs the compiled plugin with a temporary home directory. With kubectl on PATH, it also exercises both roles through kubectl using a temporary kubeconfig and a local test server.

## Access policy

| Role | Requested lifetime | Approval |
| --- | --- | --- |
| user | 60 minutes | Automatic for an authenticated workstation |
| operator | 30 minutes | The designated Telegram user must press Approve within two minutes |

For each operator request, compare the confirmation code on stderr with the Telegram card. Check the machine name and ID, cluster, namespace and lifetime before pressing Approve. Syn checks the request ID, chat and Telegram user on every answer. A machine may have one pending operator request and must wait at least 10 seconds between requests. Other machines can request access independently.

The plugin posts a random ID, item and confirmation code to `/v1/requests`. A user request returns the credential immediately. For operator access, the plugin retries with the same ID after a disconnect and polls `/v1/requests/{id}/credential` for up to two minutes. Any replica can respond. Pressing Ctrl-C leaves the card open until someone answers or the deadline passes.

Only the requesting machine can collect an approved credential, once, within a minute of approval. Syn marks the request as issued before calling the Kubernetes TokenRequest API. If nobody collects, Syn never calls Kubernetes. If issuance fails or the credential response is lost, start a new request.

## Run the server

Run `syn serve` inside the cluster. The container image is `ghcr.io/progamesigner/syn`, for linux/amd64 and linux/arm64, and runs that command by default. A stable release such as `v0.1.0` is tagged `0.1.0`, `0.1` and `latest`. From version 1 on there is also a tag for the major version. A prerelease gets only its full version. Pin the full version when you deploy.

The server listens on HTTPS port 8443. Mount the server's service account at the standard Kubernetes path. Grant it `create` on `serviceaccounts/token` for the two target accounts. Provision the `user` and `operator` service accounts and their RBAC separately. Verify effective access before rollout, including that neither account can change Syn or mint credentials.

Create an empty PostgreSQL 18 database for Syn and give its role permission to create tables and indexes. All replicas must use the same database and schema. Syn applies embedded migrations under a lock at startup and retains request history indefinitely. The database stores machine details, approval decisions and timestamps. Keep access tokens and credentials out of proxy logs as well.

Register the Syn HTTPS URL as a service with scope `syn` in Lofn. Register the public key that matches Syn's private JWK. Allow Syn to reach Lofn, PostgreSQL, Telegram and the Kubernetes API.

Run multiple replicas with rolling updates. One replica holds a PostgreSQL session advisory lock on a dedicated connection while it sends cards, polls for answers and closes cards. Use a direct connection or session pooling. When the connection closes, another replica takes over. A crash before Syn saves a Telegram message ID can leave an extra card. Both buttons refer to the same request and only the first valid decision counts.

Keep node clocks synchronized. Set `terminationGracePeriodSeconds` to at least 170. On SIGTERM or SIGINT, Syn stops accepting connections and waits up to 160 seconds for requests to finish.

| Variable | Value |
| --- | --- |
| SYN_CLUSTER | Cluster name to show in the approval |
| SYN_ACCOUNT_NAMESPACE | Namespace that holds the two service accounts, defaults to `default` |
| SYN_TARGET_NAMESPACE | Namespace the credentials are for, shown in the approval, defaults to `default` |
| SYN_URL | Exact HTTPS service URL registered with Lofn, for example `https://syn.example.com` |
| SYN_ISSUER | Lofn issuer origin, for example `https://auth.example.com` |
| SYN_TENANT | ID of the only tenant allowed to use this cluster |
| SYN_PRIVATE_KEY | Private P-256 JWK as JSON for signing ES256 introspection assertions |
| SYN_DATABASE_URL | PostgreSQL connection URL |
| SYN_CLIENT_KEY_FILE | Optional path to the old shared key of at least 32 bytes for user access during migration |
| SYN_TLS_CERT_FILE, SYN_TLS_KEY_FILE | Server certificate chain and private key paths |
| TELEGRAM_TOKEN_FILE | Path to the bot token |
| TELEGRAM_CHAT_ID | Numeric ID of the chat that receives cards |
| TELEGRAM_USER_ID | Numeric ID of the only user who can answer |

The two namespaces can be the same. SYN_TARGET_NAMESPACE only sets the text on the card. RBAC decides what a credential can reach, so bind the accounts' roles in that namespace.

Create a bot for Syn alone and add it to the chat. Syn reads button presses with `getUpdates`, so the bot must have no webhook and no other program may poll it. Keep its `callback_query_mode` at `default`.

Keep the bot token and Kubernetes credentials on the server. Supply `SYN_DATABASE_URL`, `SYN_PRIVATE_KEY`, `SYN_ISSUER` and `SYN_TENANT` from a Secret and `SYN_URL` from a ConfigMap. Restart Syn after rotating the bot token or the shared key.

## Configure kubectl

Download the binary for the workstation from [GitHub Releases](https://github.com/progamesigner/syn/releases). The files are named `syn_<version>_<os>_<arch>`, with `SHA256SUMS` beside them. Rename yours to `syn`, run `chmod +x syn` and put it on PATH. `syn version` prints the version, or `dev` for a binary built with plain `go build`.

Install `lofn` on PATH. In Lofn, choose the allowed tenant, name this machine and select Syn. Set the following variables in the workstation environment so kubectl inherits them. Use the server's exact `SYN_URL`. Set `SYN_CA_FILE` if Syn uses a private CA.

```sh
export SYN_URL=https://syn.example.com
export LOFN_ISSUER=https://auth.example.com
export LOFN_MACHINE_FILE="$HOME/.kube/syn/machine.json"
mkdir -p -m 0700 "$HOME/.kube/syn"
lofn enroll
```

Paste the enrollment code within ten minutes. Enroll each machine separately. Keep `~/.kube/syn/` on persistent storage accessible only to its owner. Syn creates this directory with mode `0700` and writes the user credential atomically to a `user-*.json` file with mode `0600`. Concurrent processes share the cache. Syn refreshes it when five minutes remain and can use the old credential until expiry if refresh fails. Each operator invocation requires a new approval and leaves no credential on disk.

Merge the following entries into your kubeconfig. Replace `my-cluster` with the existing cluster entry. Keep the ordinary context selected and choose the operator context explicitly when needed.

```yaml
users:
- name: syn-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: syn
      args: [credential, user]
      interactiveMode: Never
- name: syn-operator
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: syn
      args: [credential, operator]
      interactiveMode: Never
contexts:
- name: user
  context: {cluster: my-cluster, user: syn-user, namespace: default}
- name: operator
  context: {cluster: my-cluster, user: syn-operator, namespace: default}
```

```sh
kubectl --context user get pods
kubectl --context operator auth can-i create pods/exec
```

Run the credential command through kubectl. Its standard output contains a live token.

## Upgrade from v0.2.0

1. Deploy Lofn v0.2.1 so introspection returns the machine name. Configure the service key, database and environment above.
2. Deploy Syn v0.3.0 with the existing `SYN_CLIENT_KEY_FILE`. The old `POST /v1/credentials` endpoint accepts only `user`. Omitting the variable disables the endpoint. Keep the old Kubernetes Lease and its permissions for rollback. Finish the rollout before requesting operator access because v0.2.0 and v0.3.0 use different locks.
3. Enroll each workstation and install the new plugin. Check both contexts on each machine. Until upgraded, workstations can still read with the shared key. To roll back, restore v0.2.0 and the shared-key plugin. The old server ignores the new database.
4. After every workstation has switched, deploy v0.3.1 to remove shared-key support. Delete the shared key, Lease and Lease permissions.

## License

Third-party licenses are included in `/licenses` in container images and in the separate release license archive.
