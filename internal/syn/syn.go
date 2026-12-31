// Package syn is the Syn server and its workstation commands.
package syn

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/progamesigner/syn/internal/config"
	"github.com/progamesigner/syn/internal/sealed"
)

const (
	saDir = "/var/run/secrets/kubernetes.io/serviceaccount/"
	usage = `usage:
  syn serve
  syn credential [TARGET/]user | [TARGET/]operator
  syn seal [--file VARIABLE | --stdin] NAME
  syn run NAME -- COMMAND [ARGUMENT...]
  syn allow NAME
  syn disallow NAME
  syn version`
)

func Run(version string, args []string, in io.Reader, out io.Writer) (err error) {
	defer func() {
		var status statusError
		if errors.As(err, &status) && (status == 401 || status == 403) {
			err = fmt.Errorf("%w: check this machine and its services in Lofn", err)
		}
	}()
	ctx := context.Background()
	switch command := cmp.Or(append(args, "")...); {
	case command == "version" && len(args) == 1:
		fmt.Fprintln(out, version)
		return nil
	case command == "--help" && len(args) == 1:
		fmt.Fprintln(out, usage)
		return nil
	case command == "serve" && len(args) == 1:
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
		return runServer(ctx)
	case command == "credential" && len(args) == 2 && (strings.HasSuffix("/"+args[1], "/user") || strings.HasSuffix("/"+args[1], "/operator")):
		ca, err := workstationFile("SYN_CA_FILE", "ca.crt")
		if err != nil {
			return err
		}
		client, err := newAPI(os.Getenv("SYN_URL"), "", ca)
		if err != nil {
			return err
		}
		return execCredential(ctx, client, args[1], out, os.Stderr)
	case command == "seal" && len(args) == 2:
		return seal(ctx, sealed.Header{As: "env", Name: args[1]}, in, out, os.Stderr)
	case command == "seal" && len(args) == 3 && args[1] == "--stdin":
		return seal(ctx, sealed.Header{As: "stdin", Name: args[2]}, in, out, os.Stderr)
	case command == "seal" && len(args) == 4 && args[1] == "--file":
		return seal(ctx, sealed.Header{As: "file", Variable: args[2], Name: args[3]}, in, out, os.Stderr)
	case command == "run" && len(args) > 3 && args[2] == "--":
		w, err := newWorkstation(args[1])
		if err != nil {
			return err
		}
		return w.run(ctx, args[1], args[3:], in, out, os.Stderr)
	case (command == "allow" || command == "disallow") && len(args) == 2:
		w, err := newWorkstation(args[1])
		if err != nil {
			return err
		}
		if command == "allow" {
			return w.allow(ctx, args[1], os.Stderr)
		}
		return w.disallow(ctx, args[1], os.Stderr)
	}
	return errors.New(usage)
}

func runServer(parent context.Context) error {
	c, err := config.LoadServer(cmp.Or(os.Getenv("SYN_CONFIG_FILE"), "syn.yaml"))
	if err != nil {
		return err
	}
	var k api
	if slices.ContainsFunc(c.Targets, func(t config.Target) bool { return t.Credential == "service_account" }) {
		if k, err = newAPI("https://kubernetes.default.svc", saDir+"token", saDir+"ca.crt"); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	handler, err := newBroker(c, k)
	if err != nil {
		return err
	}
	defer handler.db.Close()
	done := make(chan struct{})
	go func() { defer close(done); handler.runTelegram(ctx) }()
	defer func() { cancel(); <-done }()
	server := http.Server{Addr: ":8443", Handler: handler, ReadTimeout: 10 * time.Second, WriteTimeout: 150 * time.Second, IdleTimeout: time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	return serve(&server, func() error { return server.ListenAndServeTLS(c.TLS.CertFile, c.TLS.KeyFile) })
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

func newBroker(c config.Server, k api) (*broker, error) {
	auth, err := newLofn(c)
	if err != nil {
		return nil, err
	}
	channel, err := newTelegram(c)
	if err != nil {
		return nil, err
	}
	key, err := sealed.ParsePrivateKey(c.Sealing.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("sealing.private_key: %w", err)
	}
	db, err := openStore(c.DatabaseURL)
	if err != nil {
		return nil, err
	}
	b := &broker{kubernetes: k, signers: map[string]signer{}, auth: auth, db: db, channel: channel, targets: c.Targets, kid: c.Sealing.KID, key: key}
	b.routes = http.NewServeMux()
	b.routes.HandleFunc("POST /v1/requests", b.authenticated(b.request))
	b.routes.HandleFunc("POST /v1/requests/{id}/{result}", b.authenticated(b.collect))
	b.routes.HandleFunc("POST /v1/files", b.authenticated(b.register))
	b.routes.HandleFunc("DELETE /v1/allowances/{name}", b.authenticated(b.disallow))
	for _, t := range c.Tenants {
		if len(t.SigningKeys) == 0 {
			continue
		}
		if b.signers[t.ID], err = newSigner(b.routes, c.TokenIssuer, t); err != nil {
			return nil, fmt.Errorf("tenant %s: %w", t.ID, err)
		}
	}
	return b, nil
}

func newTelegram(c config.Server) (telegram, error) {
	token, err := readKey(c.Telegram.TokenFile)
	if err != nil {
		return telegram{}, err
	}
	if !telegramToken.MatchString(token) {
		return telegram{}, errors.New("invalid Telegram token")
	}
	t, err := newAPI(telegramURL, "", "")
	if err != nil {
		return telegram{}, err
	}
	// Find a dead connection within sendTimeout, so that the next card or poll uses a new one.
	t.client.Transport.(*http.Transport).HTTP2 = &http.HTTP2Config{SendPingTimeout: 5 * time.Second, PingTimeout: 3 * time.Second}
	return telegram{url: t.url, token: token, client: t.client}, nil
}
