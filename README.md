# Syn

Syn issues short-lived credentials for Sleipnir. It grants routine Kubernetes read access automatically and asks the designated operator through a Telegram bot before issuing a maintenance credential.

The workstation runs a kubectl credential plugin. The server owns the access policy and calls the credential backend. Telegram carries the approval request and the answer, and never sees the Kubernetes token.

## Build and check

```sh
go build -o syn ./cmd/syn
go vet ./...
go test -race ./...
```

The tests use a fake Telegram API and never contact the real one. With kubectl on PATH the suite also launches the compiled plugin through kubectl for both roles.

## Access policy

| Role | Requested lifetime | Approval |
| --- | --- | --- |
| user | 60 minutes | Automatic for an authenticated workstation |
| operator | 30 minutes | The designated Telegram user must press Approve within two minutes |

Each request targets one cluster and one namespace configured on the server. The bot posts a card with the cluster, namespace, lifetime, request ID and confirmation code. Syn accepts an answer only from the configured user, in the configured chat, on that card's message and with that card's ID. It then calls the Kubernetes TokenRequest API. A failed or expired approval never falls back to another role.

For each operator request the plugin prints a random confirmation code to stderr. Press Approve only on the card that shows the same code.

Syn uses a Kubernetes Lease to allow one pending operator approval across all replicas. Other operator requests get HTTP 429 until the approval ends and at least 10 seconds have passed since the send attempt finished. If the holder crashes, the Lease expires within 155 seconds.

The replica handling the HTTP request keeps the pending approval in memory. A card stops working once it is answered, two minutes pass, the client disconnects or Syn restarts. Syn then edits the message to show the outcome and remove the buttons. If that edit fails, Syn restarts first or Telegram takes more than 10 seconds to confirm a new card, the old buttons stay visible but do nothing.

Approval covers one issuance. Anyone holding the resulting bearer token can use its permissions until expiry. Syn keeps no disk cache. A separate kubectl process may need another approval even if the previous token has time left.

## Run the server

Run `syn serve` inside the cluster. The container image is `ghcr.io/progamesigner/syn`, for linux/amd64 and linux/arm64, and runs that command by default. A stable release such as `v0.1.0` is tagged `0.1.0`, `0.1` and `latest`. From version 1 on there is also a tag for the major version. A prerelease gets only its full version. Pin the full version when you deploy.

The server listens on HTTPS port 8443. Mount the server's service account at the standard Kubernetes path. Grant it `create` on `serviceaccounts/token` for the two target accounts. Provision the `user` and `operator` service accounts and their RBAC separately. Verify effective access before rollout, including that neither account can change Syn or mint credentials.

Create a `coordination.k8s.io/v1` Lease named `syn-approval` in the server Pod's namespace. Grant the server service account `get` and `update` on `leases` in the `coordination.k8s.io` API group, limited to `resourceNames: ["syn-approval"]`. Syn reads the namespace from the service account mount.

You can run multiple replicas and use rolling updates. Keep node clocks synchronized and use the same Lease for all replicas polling the bot. Set `terminationGracePeriodSeconds` to at least 170. On SIGTERM or SIGINT, Syn stops accepting connections and waits up to 160 seconds for requests to finish.

| Variable | Value |
| --- | --- |
| SYN_CLUSTER | Cluster name to show in the approval |
| SYN_ACCOUNT_NAMESPACE | Namespace that holds the two service accounts, defaults to `default` |
| SYN_TARGET_NAMESPACE | Namespace the credentials are for, shown in the approval, defaults to `default` |
| SYN_LEASE_NAME | Name of the Lease shared by all replicas that use the same bot, defaults to `syn-approval` |
| SYN_CLIENT_KEY_FILE | Path to a random shared workstation key of at least 32 bytes |
| SYN_TLS_CERT_FILE, SYN_TLS_KEY_FILE | Server certificate chain and private key paths |
| TELEGRAM_TOKEN_FILE | Path to the bot token |
| TELEGRAM_CHAT_ID | Numeric ID of the chat that receives cards |
| TELEGRAM_USER_ID | Numeric ID of the only user who can answer |

The two namespaces can be the same. SYN_TARGET_NAMESPACE only sets the text on the card. RBAC decides what a credential can reach, so bind the accounts' roles in that namespace.

Create a bot for Syn alone and add it to the chat. Syn reads button presses with `getUpdates`, so the bot must have no webhook and no other program may poll it. Keep its `callback_query_mode` at `default`.

Anyone with the bot token can read and answer the bot's updates, so protect it like the workstation key. Keep the Telegram and Kubernetes credentials on the server. Restart Syn when rotating the workstation key or the bot token. Both workstations share a single identity in this version.

## Configure kubectl

Download the binary for the workstation from [GitHub Releases](https://github.com/progamesigner/syn/releases). The files are named `syn_<version>_<os>_<arch>`, with `SHA256SUMS` beside them. Rename yours to `syn`, run `chmod +x syn` and put it on PATH. `syn version` prints the version, or `dev` for a binary built with plain `go build`.

Set `SYN_URL` to the HTTPS address of Syn and `SYN_CLIENT_KEY_FILE` to the local key file. Set `SYN_CA_FILE` if Syn uses a private CA. Keep the workstation key readable only by its owner.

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

## License

Third-party licenses are included in `/licenses` in container images and in the separate release license archive.
