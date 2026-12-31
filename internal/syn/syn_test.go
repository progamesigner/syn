package syn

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
	if err := Run("dev", []string{"version"}, nil, &out); err != nil || out.String() != "dev\n" {
		t.Fatalf("version %q: %v", out.String(), err)
	}
	out.Reset()
	if err := Run("dev", []string{"--help"}, nil, &out); err != nil || out.String() != usage+"\n" {
		t.Fatalf("help %q: %v", out.String(), err)
	}
}

func TestShutdownDrainsRequests(t *testing.T) {
	pending := make(chan struct{})
	release := make(chan struct{})
	b := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(pending)
		<-release
		w.Write([]byte(`{"token":"short-lived"}`))
	})
	s := httptest.NewUnstartedServer(b)
	defer s.Config.Close()
	draining := make(chan struct{})
	s.Config.RegisterOnShutdown(func() { close(draining) })
	stopped := make(chan error, 1)
	go func() { stopped <- serve(s.Config, func() error { return s.Config.Serve(s.Listener) }) }()
	a := api{url: "http://" + s.Listener.Addr().String(), keyFile: keyFile(t, "test-key"), client: http.DefaultClient}
	var c credential
	done := make(chan error, 1)
	go func() {
		done <- a.call(t.Context(), "POST", "/v1/requests", nil, &c)
	}()
	select {
	case <-pending:
	case err := <-done:
		t.Fatalf("request ended early: %v", err)
	}
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := self.Signal(syscall.SIGTERM); err != nil {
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
	close(release)
	if err := <-done; err != nil || c.Token != "short-lived" {
		t.Fatalf("credential: %v", err)
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
}
