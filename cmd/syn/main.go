package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"time"
)

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

func main() {
	if err := run(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func run(args []string) error {
	env := os.Getenv
	if len(args) == 2 && args[0] == "credential" && (args[1] == "user" || args[1] == "operator") {
		client, err := newAPI(env("SYN_URL"), env("SYN_CLIENT_KEY_FILE"), env("SYN_CA_FILE"))
		if err != nil {
			return err
		}
		return execCredential(context.Background(), client, args[1], os.Stdout, os.Stderr)
	}
	if len(args) != 1 || args[0] != "serve" {
		return errors.New("usage: syn serve | syn credential user | syn credential operator")
	}
	for _, k := range []string{"SYN_CLUSTER", "SYN_CLIENT_KEY_FILE", "SYN_TLS_CERT_FILE", "SYN_TLS_KEY_FILE", "HUGINN_URL", "HUGINN_KEY_FILE", "HUGINN_ACCOUNT", "HUGINN_CHANNEL", "HUGINN_CHAT"} {
		if env(k) == "" {
			return fmt.Errorf("missing %s", k)
		}
	}
	ns := env("SYN_NAMESPACE")
	if ns == "" {
		ns = "default"
	}
	if len(ns) > 63 || !regexp.MustCompile("^[a-z0-9]([-a-z0-9]*[a-z0-9])?$").MatchString(ns) {
		return errors.New("invalid namespace")
	}
	key, err := readKey(env("SYN_CLIENT_KEY_FILE"))
	if err != nil {
		return err
	}
	if len(key) < 32 {
		return errors.New("client key must be at least 32 bytes")
	}
	k, err := newAPI("https://kubernetes.default.svc", saDir+"token", saDir+"ca.crt")
	if err != nil {
		return err
	}
	h, err := newAPI(env("HUGINN_URL"), env("HUGINN_KEY_FILE"), env("HUGINN_CA_FILE"))
	if err != nil {
		return err
	}
	handler := &broker{clientKey: key, issuer: kubernetes{k, ns}, approval: huginn{
		api: h, account: env("HUGINN_ACCOUNT"), channel: env("HUGINN_CHANNEL"), chat: env("HUGINN_CHAT"), namespace: ns, cluster: env("SYN_CLUSTER"),
	}}
	server := http.Server{Addr: ":8443", Handler: handler, ReadTimeout: 10 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	return server.ListenAndServeTLS(env("SYN_TLS_CERT_FILE"), env("SYN_TLS_KEY_FILE"))
}
