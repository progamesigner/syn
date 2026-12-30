package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out); err != nil || out.String() != "dev\n" {
		t.Fatalf("version %q: %v", out.String(), err)
	}
}

func TestShutdownDuringApproval(t *testing.T) {
	b, f, _ := testBroker(t)
	pending := make(chan struct{})
	f.reply = func(chat, message int64) any {
		close(pending)
		return map[string]any{"message_id": message, "chat": map[string]any{"id": chat}}
	}
	s := httptest.NewUnstartedServer(b)
	defer s.Config.Close()
	draining := make(chan struct{})
	s.Config.RegisterOnShutdown(func() { close(draining) })
	stopped := make(chan error, 1)
	go func() { stopped <- serve(s.Config, func() error { return s.Config.Serve(s.Listener) }) }()
	a := api{"http://" + s.Listener.Addr().String(), keyFile(t, "test-key"), http.DefaultClient}
	var c credential
	done := make(chan error, 1)
	go func() {
		done <- a.call(t.Context(), "POST", "/v1/credentials", map[string]string{"role": "operator", "code": "ABC-234"}, &c)
	}()
	select {
	case <-pending:
	case err := <-done:
		t.Fatalf("request ended early: %v", err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-draining:
	case <-time.After(2 * time.Second):
		t.Fatal("still accepting connections")
	}
	select {
	case err := <-stopped:
		t.Fatalf("server stopped early: %v", err)
	default:
	}
	f.approve(0)
	if err := <-done; err != nil || c.Token != "short-lived" {
		t.Fatalf("credential: %v", err)
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
}
