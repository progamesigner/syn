# Syn

Syn issues short-lived credentials for Sleipnir. It grants routine Kubernetes read access automatically and asks the designated operator through Huginn before issuing a maintenance credential.

The workstation runs a kubectl credential plugin. The server owns the access policy and calls the credential backend. Huginn receives the approval request and never handles the Kubernetes token.

## Build and check

```sh
go build -o syn ./cmd/syn
go vet ./...
go test -race ./...
```

The tests run against local HTTPS fixtures. With kubectl on PATH the suite also launches the compiled plugin through kubectl for both roles.

## Access policy

| Role | Requested lifetime | Approval |
| --- | --- | --- |
| user | 60 minutes | Automatic for an authenticated workstation |
| operator | 30 minutes | The designated Huginn account must press Approve within two minutes |

Each request targets one cluster and one namespace configured on the server. Syn sends the role, cluster, namespace, lifetime, request ID and confirmation code to Huginn. It checks the interaction ID, prompt, recipient, expiry, delivery and answer before calling the Kubernetes TokenRequest API. A failed or expired approval never falls back to another role.

For each operator request the plugin prints a random confirmation code to stderr. Press Approve only on the card that shows the same code.

A server allows one pending operator approval and rejects other operator requests with HTTP 429 until it ends. It also rejects them for at least 10 seconds after it creates a card, even if that approval has already ended. If an approval ends without an answer, Syn cancels the card. If Syn cannot confirm that the card is closed, it keeps rejecting operator requests for two minutes. The limit is per server process, so run a single replica.

Approval covers one issuance. Anyone holding the resulting bearer token can use its permissions until expiry. Syn keeps no disk cache. A separate kubectl process may need another approval even if the previous token has time left.

## Run the server

Run `syn serve` inside the cluster. It listens on HTTPS port 8443. Mount the server's service account at the standard Kubernetes path. Give it only the ability to create `serviceaccounts/token` requests for the two target accounts. Provision the `user` and `operator` service accounts and their RBAC separately. Verify effective access before rollout, including that neither account can change Syn or Huginn or mint credentials.

| Variable | Value |
| --- | --- |
| SYN_CLUSTER | Cluster name to show in the approval |
| SYN_NAMESPACE | Namespace of the two accounts, defaults to `default` |
| SYN_CLIENT_KEY_FILE | Path to a random shared workstation key of at least 32 bytes |
| SYN_TLS_CERT_FILE, SYN_TLS_KEY_FILE | Server certificate chain and private key paths |
| HUGINN_URL | HTTPS endpoint of Huginn |
| HUGINN_KEY_FILE | Path to a dedicated Huginn API key restricted to the intended destination |
| HUGINN_ACCOUNT | Linked recipient account handle |
| HUGINN_CHANNEL, HUGINN_CHAT | Target channel and chat |
| HUGINN_CA_FILE | Optional private CA bundle |

Use different keys for Syn and Huginn. Keep the Huginn and Kubernetes credentials on the server. Restart Syn when rotating the workstation key. Both workstations share a single identity in this version.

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
