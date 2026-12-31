# Syn

Syn issues short-lived credentials for Sleipnir. It grants routine Kubernetes read access automatically and asks the designated operator through a Telegram bot before issuing a maintenance credential. After approval it can also unlock a [sealed file](#use-sealed-files), which holds a fixed token for a service that cannot issue short-lived ones.

The kubectl credential plugin runs `lofn token <SYN_URL>` on the workstation. Syn checks each request and each poll with Lofn at `/oauth/introspect`. It accepts active `instance` tokens for a configured tenant with the `syn` scope. Revoking a machine blocks new requests and collection immediately. Kubernetes credentials already issued remain usable until they expire.

## Build and check

```sh
go build -o syn ./cmd/syn
go generate ./internal/db
go vet ./...
go test -race ./...
```

Set `SYN_TEST_POSTGRES_URL` to a PostgreSQL 18 URL first. Use a disposable database named `syn` where the test role can create schemas. After adding a migration, `go generate` applies it there and rebuilds the Jet code in `internal/db`. Each test uses its own schema. The database tests fail if the variable is missing. The suite uses fake Lofn, Telegram and Kubernetes endpoints. It runs the compiled plugin with a temporary home directory. With kubectl on PATH, it also exercises both roles through kubectl using a temporary kubeconfig and a local test server.

## Access policy

| Role | Requested lifetime | Approval |
| --- | --- | --- |
| user | 60 minutes | Automatic for an authenticated workstation |
| operator | 30 minutes | The designated Telegram user must press Approve within two minutes |

For each operator request, compare the confirmation code on stderr with the Telegram card. Check the machine name and ID, tenant, cluster, namespace and lifetime before pressing Approve. Syn checks the request ID, chat and Telegram user on every answer. A machine may have one pending card and must wait at least 10 seconds between requests that need one. Other machines can request access independently.

The plugin posts a random ID, item and confirmation code to `/v1/requests`. A user request returns the credential immediately. For operator access, the plugin retries with the same ID after a disconnect and polls `/v1/requests/{id}/credential` for up to two minutes. Any replica can respond. Pressing Ctrl-C leaves the card open until someone answers or the deadline passes.

Only the requesting machine can collect an approved credential, once, within a minute of approval. Syn marks the request as issued before calling the Kubernetes TokenRequest API. If nobody collects, Syn never calls Kubernetes. If issuance fails or the credential response is lost, start a new request.

## Run the server

Run `syn serve` inside the cluster. The container image is `ghcr.io/progamesigner/syn`, for linux/amd64 and linux/arm64, and runs that command by default. A stable release such as `v0.1.0` is tagged `0.1.0`, `0.1` and `latest`. From version 1 on there is also a tag for the major version. A prerelease gets only its full version. Pin the full version when you deploy.

The server listens on HTTPS port 8443. Mount the server's service account at the standard Kubernetes path. Grant it `create` on `serviceaccounts/token` for the two target accounts. Provision the `user` and `operator` service accounts and their RBAC separately. Verify effective access before rollout, including that neither account can change Syn or mint credentials.

Create an empty PostgreSQL 18 database for Syn and give its role permission to create tables and indexes. All replicas must use the same database and schema. Syn does not change the schema itself. The image includes dbmate, so run it as an init container before `syn serve`:

```sh
/dbmate --url "$SYN_DATABASE_URL" --migrations-dir /migrations --no-dump-schema --migration-lock migrate
```

Syn retains request history indefinitely. The database stores machine details, sealed file and program names, a hash of each registered file's header and sealed key, approval decisions and timestamps. It never stores secrets or keys. Keep access tokens and credentials out of proxy logs as well.

Register the Syn HTTPS URL as a service with scope `syn` in Lofn. Create a tenant there before you start Syn. The address of its page ends with the tenant ID that `tenant` needs, after `?tenant=`. Allow Syn to reach Lofn, PostgreSQL, Telegram and the Kubernetes API.

Create the key pair outside the checkout. The `-priv.json` file holds the value of `SYN_PRIVATE_KEY`. Register the contents of the `-pub.json` file with Lofn.

```sh
go run github.com/go-jose/go-jose/v4/jose-util@v4.1.9 generate-key --use sig --alg ES256
```

Run multiple replicas with rolling updates. One replica holds a PostgreSQL session advisory lock on a dedicated connection while it sends cards, polls for answers and closes cards. Use a direct connection or session pooling. When the connection closes, another replica takes over. If a replica disappears without closing it, PostgreSQL ends that session after 8 seconds. A crash before Syn saves a Telegram message ID can leave an extra card. Both buttons refer to the same request and only the first valid decision counts.

Keep node clocks synchronized. Set `terminationGracePeriodSeconds` to at least 170. On SIGTERM or SIGINT, Syn stops accepting connections and waits up to 160 seconds for requests to finish.

Syn reads its settings from the YAML file named by `SYN_CONFIG_FILE`, or `syn.yaml` in the working directory. Start from [syn.example.yaml](syn.example.yaml). `${VAR}` in a value is replaced from the environment. An unset variable or an unknown key stops Syn.

A target's `namespace` only sets the text on the card. RBAC decides what a credential can reach, so bind the accounts' roles in that namespace.

### Issue credentials for other clusters

A target with `credential: signed` gets a token that Syn signs itself, so Syn needs no access to that cluster. [syn.example.yaml](syn.example.yaml) shows the settings. v0.4.0 rejects them, so finish the upgrade before you add them. Create each tenant's signing key with the same command as `SYN_PRIVATE_KEY`.

Use a new tenant or target only once every replica has the new settings. Before you go back to v0.4.0, remove these settings from every replica and wait three minutes. Otherwise v0.4.0 can turn an approval for another cluster into an operator credential for its own.

`token_issuer` is a public HTTPS address that reaches Syn. Expose only `/<tenant>/.well-known/openid-configuration` and `/<tenant>/jwks` there. Start the target cluster's API server with `--authentication-config` and a file like this:

```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: https://id.example.org/ten_example
    audiences: [remote]
  claimValidationRules:
  - expression: claims.exp - claims.iat <= 3600
    message: token lives too long
  claimMappings:
    username: {claim: sub, prefix: "syn:ten_example:"}
    groups: {claim: groups, prefix: "syn:ten_example:"}
```

Then bind roles to the groups `syn:ten_example:user` and `syn:ten_example:operator`. The audience is the target's name.

To rotate a signing key, add the new one second and roll out. After at least ten minutes, put it first and roll out again. Remove the old one an hour after that. Start each wait once every replica has the new settings. A proxy must not add `Cache-Control: max-age` to the two public endpoints, because the API server then rejects tokens from the new key until it expires.

### Create the sealing key

Create the key pair for sealed files once:

```sh
openssl genpkey -algorithm X25519 -outform DER -out key.der
tail -c 32 key.der | basenc --base64url | tr -d =
openssl pkey -inform DER -in key.der -pubout -outform DER | tail -c 32 | basenc --base64url | tr -d =
```

The second command prints the private key for `sealing.private_key` and the third prints the public key for workstations. Back up the private key, then delete `key.der`. If you lose the private key, no sealed file can be opened again.

Create a bot for Syn alone and add it to the chat. Syn reads button presses with `getUpdates`, so the bot must have no webhook and no other program may poll it. Keep its `callback_query_mode` at `default`.

Keep the bot token and Kubernetes credentials on the server. Supply `SYN_DATABASE_URL`, `SYN_PRIVATE_KEY` and `SYN_SEALING_KEY` from a Secret and the YAML file from a ConfigMap. Restart Syn after rotating the bot token.

## Configure kubectl

Download the binary for the workstation from [GitHub Releases](https://github.com/progamesigner/syn/releases). Choose Linux or macOS (amd64 or arm64) or Windows (amd64). Check the file against `SHA256SUMS`. On Linux and macOS, rename it to `syn` and run `chmod +x syn`. On Windows, rename it to `syn.exe`. Put both Syn and Lofn on PATH.

In Lofn, choose the tenant, name this machine and select Syn. Enroll it with the following command on Linux or macOS.

```sh
LOFN_ISSUER=https://auth.example.org lofn enroll
```

On Windows, use PowerShell.

```powershell
$env:LOFN_ISSUER = "https://auth.example.org"
lofn enroll
```

If Syn uses a private CA, save its PEM bundle as `~/.kube/syn/ca.crt`. `SYN_CA_FILE` overrides this path. The sealed file commands take the CA only from `ca_file` in their YAML file.

Lofn, Syn and Fulla share the machine file in Lofn's default location. If `~/.kube/syn/machine.json` exists, Syn uses that one instead. `LOFN_MACHINE_FILE` overrides both.

Paste the enrollment code within ten minutes. Enroll each machine separately. Keep the machine file and `~/.kube/syn/` on persistent storage accessible only to their owner. Syn writes the user credential atomically to a `user-*.json` file. On Linux and macOS, Syn creates the directory with mode `0700` and the file with mode `0600`. Concurrent processes share the cache. Syn refreshes it when five minutes remain and can use the old credential until expiry if refresh fails. Each operator invocation requires a new approval and leaves no credential on disk.

Merge the following entries into your kubeconfig. Set `SYN_URL` to the exact server URL in both entries. Replace `my-cluster` with the existing cluster entry. Keep the ordinary context selected and choose the operator context explicitly when needed.

```yaml
users:
- name: syn-user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: syn
      args: [credential, user]
      env:
      - {name: SYN_URL, value: "https://syn.example.org"}
      interactiveMode: Never
- name: syn-operator
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: syn
      args: [credential, operator]
      env:
      - {name: SYN_URL, value: "https://syn.example.org"}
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

For another target, use `args: [credential, remote/user]` or `args: [credential, remote/operator]` with its name. Without a name, Syn uses the target with `credential: service_account` and refuses the request if the tenant has none.

Run the credential command through kubectl. Its standard output contains a live token.

## Use sealed files

Enroll the machine as described above. Then write a YAML file and set `SYN_CONFIG_FILE` to its path. There is no default path, because the file names a command to run.

```yaml
version: 1
url: https://syn.example.org
# ca_file: /path/to/ca.pem
public_key: <Syn's public key>
kid: "2026"
tenant: ten_example
# Syn adds the file's name as the last argument and reads the sealed file from standard output.
fetch: [my-storage, get]
```

Get the public key from whoever runs Syn, not from the storage service.

Seal a secret from standard input and store the output wherever `fetch` can find it. `syn seal` encrypts it on the workstation and registers the file with Syn, so it needs a connection. It sends only the header and the sealed key. Syn opens only files registered this way, so a file that someone swaps in the storage service does not open.

| Command | What the program receives |
| --- | --- |
| `syn seal NAME` | Environment variables, from `NAME=value` lines |
| `syn seal --file VARIABLE NAME` | A temporary file, with its path in the variable |
| `syn seal --stdin NAME` | The content on standard input |

```sh
syn seal github < github.env | my-storage put github
syn run github -- gh repo list
```

In PowerShell, seal through `cmd`, because PowerShell has no `<`:

```powershell
cmd /c "syn seal github < github.env | my-storage put github"
```

`syn run` asks for approval in Telegram, starts the program and exits with its exit code. The card shows the name, the machine and the program that the machine reported. Syn receives the file's header and sealed key, never the encrypted content. The temporary file is in `/dev/shm` where that exists and is removed when the program ends.

`syn allow NAME` asks once, then lets this machine unlock that name without a card. `syn disallow NAME` ends that.

Deleting a stored file does not revoke it, because a machine may have kept a copy. Run `syn disallow` on each machine that has an allowance and replace the token itself. An allowance covers any program on that machine, so only seal tokens that are limited and easy to revoke.

## License

Third-party licenses are included in `/licenses` in container images and in the separate release license archive.
