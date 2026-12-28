#!/usr/bin/env bash
set -euo pipefail

image=${1:?usage: check-image.sh IMAGE}
fixtures=$(mktemp -d)
container=
cleanup() {
  if [[ -n $container ]]; then docker rm -f "$container" >/dev/null; fi
  rm -rf "$fixtures"
}
trap cleanup EXIT

# All credentials below are disposable fixtures; the container has no network access.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$fixtures/key.pem" \
  -out "$fixtures/cert.pem" 2>/dev/null
printf '%s\n' synthetic-workstation-key-for-image-check-only > "$fixtures/client-key"
printf '%s\n' wrong-workstation-key-for-image-check-only > "$fixtures/wrong-key"
printf '%s\n' 123456:synthetic-token_value > "$fixtures/bot-token"
mkdir "$fixtures/kubernetes"
cp "$fixtures/cert.pem" "$fixtures/kubernetes/ca.crt"
printf '%s\n' synthetic-service-account-token > "$fixtures/kubernetes/token"
chmod 755 "$fixtures" "$fixtures/kubernetes"
chmod 644 "$fixtures"/*-key "$fixtures"/*.pem "$fixtures/bot-token" "$fixtures/kubernetes/"*

test "$(docker image inspect "$image" --format '{{.Config.User}}')" = 65532:65532
container=$(docker run -d --read-only --network none --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount "type=bind,src=$fixtures,dst=/fixtures,readonly" \
  --mount "type=bind,src=$fixtures/kubernetes,dst=/var/run/secrets/kubernetes.io/serviceaccount,readonly" \
  -e SYN_TLS_CERT_FILE=/fixtures/cert.pem -e SYN_TLS_KEY_FILE=/fixtures/key.pem \
  -e SYN_CLIENT_KEY_FILE=/fixtures/client-key -e TELEGRAM_TOKEN_FILE=/fixtures/bot-token \
  -e SYN_CLUSTER=test -e SYN_ACCOUNT_NAMESPACE=fensalir -e SYN_TARGET_NAMESPACE=fensalir \
  -e TELEGRAM_CHAT_ID=-1001234567890 -e TELEGRAM_USER_ID=4242 "$image")

for attempt in {1..30}; do
  if [[ $(docker inspect "$container" --format '{{.State.Running}}') != true ]]; then
    docker logs "$container"
    exit 1
  fi
  if docker exec -e SYN_URL=https://localhost:8443 -e SYN_CA_FILE=/fixtures/cert.pem \
    -e SYN_CLIENT_KEY_FILE=/fixtures/wrong-key "$container" /syn credential user \
    >"$fixtures/stdout" 2>"$fixtures/stderr"; then
    echo 'The server accepted the wrong workstation key' >&2
    exit 1
  fi
  if grep -q 'HTTP 401$' "$fixtures/stderr"; then
    test ! -s "$fixtures/stdout"
    echo 'HTTPS server started as UID 65532 with a read-only root and rejected the wrong key'
    exit 0
  fi
  sleep 1
done
cat "$fixtures/stderr" >&2
exit 1
