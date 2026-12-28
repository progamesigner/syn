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

Checks also build the container for `linux/amd64` and `linux/arm64`. They start each image as UID 65532 with a read-only root, no capabilities and no network access, then check HTTPS authentication using disposable fixtures. To run this check locally with Docker, build the image and run `bash scripts/check-image.sh syn:test`.

## Publish the image

A push to `main` runs Checks before publishing the private image `ghcr.io/progamesigner/syn:sha-<first-seven-commit-characters>`. Pushes to other branches run Checks without publishing. Existing commit images are preserved, and their full revision label must match the commit.

A `vX.Y.Z` tag, including a prerelease such as `v0.1.0-rc.1`, promotes that commit's existing image to `X.Y.Z` without rebuilding. Release requires the tagged commit to belong to `main` and have a successful main Publish run. It verifies the full revision label and the promoted digest, and refuses to replace a version with a different image. No `latest` or abbreviated version tags are published.

Wait for the exact main commit's Publish run to pass before creating a signed version tag. The workflows do not create a GitHub Release or deploy the service. Syn has no runtime version declaration; the Git tag and image digest identify the release.

## Access policy

| Role | Requested lifetime | Approval |
| --- | --- | --- |
| user | 60 minutes | Automatic for an authenticated workstation |
| operator | 30 minutes | The designated Telegram user must press Approve within two minutes |

Each request targets one cluster and one namespace configured on the server. The bot posts a card with the cluster, namespace, lifetime, request ID and confirmation code. Syn accepts an answer only from the configured user, in the configured chat, on that card's message and with that card's ID. It then calls the Kubernetes TokenRequest API. A failed or expired approval never falls back to another role.

For each operator request the plugin prints a random confirmation code to stderr. Press Approve only on the card that shows the same code.

A server allows one pending operator approval and rejects other operator requests with HTTP 429 until it ends. It also rejects them for at least 10 seconds after it tries to send a card, even if that approval has already ended.

Syn keeps the pending approval in memory. A card stops working once it is answered, two minutes pass, the client disconnects or Syn restarts. Syn then edits the message to show the outcome and remove the buttons. If that edit fails, Syn restarts first or Telegram takes more than 10 seconds to confirm a new card, the old buttons stay visible but do nothing. The limits are per server process, so run a single replica.

Approval covers one issuance. Anyone holding the resulting bearer token can use its permissions until expiry. Syn keeps no disk cache. A separate kubectl process may need another approval even if the previous token has time left.

## Run the server

Run `syn serve` inside the cluster. It listens on HTTPS port 8443. Mount the server's service account at the standard Kubernetes path. Give it only the ability to create `serviceaccounts/token` requests for the two target accounts. Provision the `user` and `operator` service accounts and their RBAC separately. Verify effective access before rollout, including that neither account can change Syn or mint credentials.

| Variable | Value |
| --- | --- |
| SYN_CLUSTER | Cluster name to show in the approval |
| SYN_ACCOUNT_NAMESPACE | Namespace that holds the two service accounts, defaults to `default` |
| SYN_TARGET_NAMESPACE | Namespace the credentials are for, shown in the approval, defaults to `default` |
| SYN_CLIENT_KEY_FILE | Path to a random shared workstation key of at least 32 bytes |
| SYN_TLS_CERT_FILE, SYN_TLS_KEY_FILE | Server certificate chain and private key paths |
| TELEGRAM_TOKEN_FILE | Path to the bot token |
| TELEGRAM_CHAT_ID | Numeric ID of the chat that receives cards |
| TELEGRAM_USER_ID | Numeric ID of the only user who can answer |

The two namespaces can be the same. SYN_TARGET_NAMESPACE only sets the text on the card. RBAC decides what a credential can reach, so bind the accounts' roles in that namespace.

Create a bot for Syn alone and add it to the chat. Syn reads button presses with `getUpdates`, so the bot must have no webhook and no other program may poll it. Keep its `callback_query_mode` at `default`.

Anyone with the bot token can read and answer the bot's updates, so protect it like the workstation key. Keep the Telegram and Kubernetes credentials on the server. Restart Syn when rotating the workstation key or the bot token. Both workstations share a single identity in this version.

## Configure kubectl

Install the binary on PATH and set `SYN_URL` to the HTTPS address of Syn and `SYN_CLIENT_KEY_FILE` to the local key file. Set `SYN_CA_FILE` if Syn uses a private CA. Keep the workstation key readable only by its owner.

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
