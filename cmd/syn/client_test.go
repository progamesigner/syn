package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCredentialPlugin(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "syn")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	write := func(name string, data []byte, mode os.FileMode) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, data, mode); err != nil {
			t.Fatal(err)
		}
		return file
	}
	write("lofn", []byte(`#!/bin/sh
[ "$1" = token ] && [ "$2" = "$SYN_URL" ] || exit 1
echo call >> "$HOME/calls"
echo fake-access
`), 0700)
	var users, operators, polls atomic.Int32
	var mu sync.Mutex
	var first request
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer fake-access" {
			t.Error("wrong authentication")
			w.WriteHeader(401)
			return
		}
		role := "user"
		if r.URL.Path == "/v1/requests" {
			var req request
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.ID == uuid.Nil {
				t.Error("bad request")
				w.WriteHeader(400)
				return
			}
			switch req.Item {
			case "user":
				if req.Code != "" {
					t.Error("unexpected code")
				}
				users.Add(1)
			case "operator":
				if !confirmationCode.MatchString(req.Code) {
					t.Error("bad confirmation code")
				}
				switch operators.Add(1) {
				case 1:
					first = req
					panic(http.ErrAbortHandler)
				case 2:
					if req != first {
						t.Error("changed request on retry")
					}
				default:
					if req.ID == first.ID {
						t.Error("reused operator ID")
					}
					first = req
				}
				fmt.Fprint(w, `{"status":"pending"}`)
				return
			default:
				t.Error("unknown role")
				w.WriteHeader(400)
				return
			}
		} else if r.URL.Path == path(first) {
			switch polls.Add(1) {
			case 1:
				w.WriteHeader(202)
				return
			case 2:
				panic(http.ErrAbortHandler)
			}
			role = "operator"
		} else {
			t.Error("wrong path")
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(credential{"fake-" + role, time.Now().Add(20 * time.Minute)})
	}))
	defer server.Close()
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
	runPlugin := func(role string) {
		cmd := exec.CommandContext(t.Context(), bin, "credential", role)
		cmd.Env = []string{"HOME=" + dir, "PATH=" + dir, "SYN_URL=" + server.URL, "SYN_CA_FILE=" + ca}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		var doc struct {
			APIVersion, Kind string
			Status           credential
		}
		if err != nil || json.Unmarshal(out, &doc) != nil || doc.APIVersion != "client.authentication.k8s.io/v1" || doc.Kind != "ExecCredential" || doc.Status.Token != "fake-"+role {
			t.Errorf("%s failed: %v %s", role, err, stderr.String())
		}
		if (role == "operator") != strings.Contains(stderr.String(), "confirmation code") {
			t.Errorf("unexpected notice for %s", role)
		}
	}
	var group sync.WaitGroup
	for range 6 {
		group.Go(func() { runPlugin("user") })
	}
	group.Wait()
	if users.Load() != 1 {
		t.Fatalf("got %d user requests", users.Load())
	}
	cache := filepath.Join(dir, ".kube", "syn")
	files, err := os.ReadDir(cache)
	if err != nil || len(files) != 1 {
		t.Fatal("missing cache or leftover temporary file")
	}
	file := filepath.Join(cache, files[0].Name())
	for name, mode := range map[string]os.FileMode{cache: 0700, file: 0600} {
		info, err := os.Stat(name)
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("wrong permissions for %s", name)
		}
	}
	raw, _ := json.Marshal(credential{"old", time.Now().Add(5 * time.Minute)})
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	runPlugin("user")
	runPlugin("operator")
	runPlugin("operator")
	calls, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil || strings.Count(string(calls), "call") != 4 || users.Load() != 2 || operators.Load() != 3 || polls.Load() != 4 {
		t.Error("wrong refresh or retry count")
	}
	files, err = os.ReadDir(cache)
	data, readErr := os.ReadFile(file)
	if err != nil || readErr != nil || len(files) != 1 || !bytes.Contains(data, []byte("fake-user")) || bytes.Contains(data, []byte("operator")) {
		t.Error("operator cache leak")
	}
}
