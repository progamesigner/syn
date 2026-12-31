package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

var version = "dev"

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(out, version)
		return nil
	}
	env := os.Getenv
	if len(args) == 2 && args[0] == "credential" && (args[1] == "user" || args[1] == "operator") {
		client, err := newAPI(env("SYN_URL"), env("SYN_CLIENT_KEY_FILE"), env("SYN_CA_FILE"))
		if err != nil {
			return err
		}
		return execCredential(context.Background(), client, args[1], out, os.Stderr)
	}
	if len(args) != 1 || args[0] != "serve" {
		return errors.New("usage: syn serve | syn credential user | syn credential operator | syn version")
	}
	for _, k := range []string{"SYN_TLS_CERT_FILE", "SYN_TLS_KEY_FILE"} {
		if env(k) == "" {
			return fmt.Errorf("missing %s", k)
		}
	}
	k, err := newAPI("https://kubernetes.default.svc", saDir+"token", saDir+"ca.crt")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handler, err := newBroker(ctx, env, k)
	if err != nil {
		return err
	}
	defer handler.db.Close()
	done := make(chan struct{})
	go func() { defer close(done); handler.runTelegram(ctx) }()
	defer func() { cancel(); <-done }()
	server := http.Server{Addr: ":8443", Handler: handler, ReadTimeout: 10 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	return serve(&server, func() error { return server.ListenAndServeTLS(env("SYN_TLS_CERT_FILE"), env("SYN_TLS_KEY_FILE")) })
}

func serve(server *http.Server, listen func() error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- listen() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 160*time.Second)
		defer cancel()
		return server.Shutdown(drain)
	}
}

func newBroker(ctx context.Context, env func(string) string, k api) (*broker, error) {
	for _, k := range []string{"SYN_CLUSTER", "SYN_DATABASE_URL", "SYN_ISSUER", "SYN_URL", "SYN_TENANT", "SYN_PRIVATE_KEY", "TELEGRAM_TOKEN_FILE", "TELEGRAM_CHAT_ID", "TELEGRAM_USER_ID"} {
		if env(k) == "" {
			return nil, fmt.Errorf("missing %s", k)
		}
	}
	accounts, err := namespace(env, "SYN_ACCOUNT_NAMESPACE")
	if err != nil {
		return nil, err
	}
	target, err := namespace(env, "SYN_TARGET_NAMESPACE")
	if err != nil {
		return nil, err
	}
	auth, err := newLofn(env)
	if err != nil {
		return nil, err
	}
	var key string
	if env("SYN_CLIENT_KEY_FILE") != "" {
		key, err = readKey(env("SYN_CLIENT_KEY_FILE"))
		if err != nil {
			return nil, err
		}
		if len(key) < 32 {
			return nil, errors.New("client key must be at least 32 bytes")
		}
	}
	channel, err := newTelegram(env)
	if err != nil {
		return nil, err
	}
	db, err := openStore(ctx, env("SYN_DATABASE_URL"))
	if err != nil {
		return nil, err
	}
	return &broker{clientKey: key, issuer: kubernetes{k, accounts}, auth: auth, db: db, channel: channel, cluster: env("SYN_CLUSTER"), namespace: target}, nil
}

func newTelegram(env func(string) string) (telegram, error) {
	token, err := readKey(env("TELEGRAM_TOKEN_FILE"))
	if err != nil {
		return telegram{}, err
	}
	if !telegramToken.MatchString(token) {
		return telegram{}, errors.New("invalid Telegram token")
	}
	chat, err := strconv.ParseInt(env("TELEGRAM_CHAT_ID"), 10, 64)
	if err != nil || chat == 0 {
		return telegram{}, errors.New("invalid TELEGRAM_CHAT_ID")
	}
	user, err := strconv.ParseInt(env("TELEGRAM_USER_ID"), 10, 64)
	if err != nil || user <= 0 {
		return telegram{}, errors.New("invalid TELEGRAM_USER_ID")
	}
	t, err := newAPI(telegramURL, "", "")
	if err != nil {
		return telegram{}, err
	}
	// Find a dead connection within sendTimeout, so that the next card or poll uses a new one.
	t.client.Transport.(*http.Transport).HTTP2 = &http.HTTP2Config{SendPingTimeout: 5 * time.Second, PingTimeout: 3 * time.Second}
	return telegram{url: t.url, token: token, chat: chat, user: user, client: t.client}, nil
}

var namespaceName = regexp.MustCompile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")

func namespace(env func(string) string, name string) (string, error) {
	ns := cmp.Or(env(name), "default")
	if len(ns) > 63 || !namespaceName.MatchString(ns) {
		return "", fmt.Errorf("invalid %s", name)
	}
	return ns, nil
}
