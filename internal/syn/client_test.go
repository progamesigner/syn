package syn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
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
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/syn").CombinedOutput(); err != nil {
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
[ "$LOFN_MACHINE_FILE" = "${EXPECTED_MACHINE:-$HOME/.kube/syn/machine.json}" ] || exit 1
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
	cache := filepath.Join(dir, ".kube", "syn")
	if err := os.MkdirAll(cache, 0700); err != nil {
		t.Fatal(err)
	}
	write(".kube/syn/machine.json", nil, 0600)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	write(".kube/syn/ca.crt", ca, 0600)
	runPlugin := func(role string, env ...string) {
		cmd := exec.CommandContext(t.Context(), bin, "credential", role)
		cmd.Env = append([]string{"HOME=" + dir, "PATH=" + dir, "SYN_URL=" + server.URL}, env...)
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
	files, err := filepath.Glob(filepath.Join(cache, "user-*.json"))
	if err != nil || len(files) != 1 {
		t.Fatal("expected one user cache file")
	}
	file := files[0]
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
	write(".kube/syn/ca.crt", nil, 0600)
	machine := write("custom.json", nil, 0600)
	runPlugin("operator", "SYN_CA_FILE="+write("ca.pem", ca, 0600), "LOFN_MACHINE_FILE="+machine, "EXPECTED_MACHINE="+machine)
	calls, err := os.ReadFile(filepath.Join(dir, "calls"))
	if err != nil || strings.Count(string(calls), "call") != 4 || users.Load() != 2 || operators.Load() != 3 || polls.Load() != 4 {
		t.Error("wrong refresh or retry count")
	}
	entries, err := os.ReadDir(cache)
	data, readErr := os.ReadFile(file)
	if err != nil || readErr != nil || len(entries) != 4 || !bytes.Contains(data, []byte("fake-user")) || bytes.Contains(data, []byte("operator")) {
		t.Error("operator cache leak")
	}
}

func fakeLofn(t *testing.T, script string) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lofn"), []byte("#!/bin/sh\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("HOME", dir)
	t.Setenv("LOFN_MACHINE_FILE", filepath.Join(dir, "lofn"))
}

func TestUserUnreachable(t *testing.T) {
	fakeLofn(t, "echo access-a")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(credential{"cached", time.Now().Add(4 * time.Minute)})
	}))
	a := api{url: server.URL, client: server.Client()}
	var out bytes.Buffer
	err := execCredential(t.Context(), a, "user", &out, io.Discard)
	server.Close()
	if err != nil {
		t.Fatal(err)
	}
	for _, cached := range []bool{true, false} {
		if !cached {
			t.Setenv("HOME", t.TempDir())
		}
		out.Reset()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		err = execCredential(ctx, a, "user", &out, io.Discard)
		if ctx.Err() != nil || cached != (err == nil) || cached != strings.Contains(out.String(), "cached") {
			t.Errorf("cached=%v: %v, deadline=%v", cached, err, ctx.Err())
		}
		cancel()
	}
}

func TestSlowWorkstationClock(t *testing.T) {
	fakeLofn(t, "echo access-a")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(credential{"fresh", time.Now().Add(time.Hour + time.Minute)})
	}))
	defer server.Close()
	if err := execCredential(t.Context(), api{url: server.URL, client: server.Client()}, "user", io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestCachePerTargetAndMachine(t *testing.T) {
	fakeLofn(t, "echo access-a")
	file := keyFile(t, "machine a")
	t.Setenv("LOFN_MACHINE_FILE", file)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		target, named := body["target"]
		// v0.4.0 refuses a request with an unknown field.
		if !named {
			target = "home"
		}
		json.NewEncoder(w).Encode(credential{fmt.Sprintf("%v-%d", target, calls), time.Now().Add(30 * time.Minute)})
	}))
	defer server.Close()
	dir := filepath.Join(os.Getenv("HOME"), ".kube", "syn")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(credential{"v0.4.0", time.Now().Add(30 * time.Minute)})
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("user-%x.json", sha256.Sum256([]byte(server.URL+"\x00"+file)))), old, 0600); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ name, machine, want string }{
		{"user", "machine a", "home-1"}, {"remote/user", "machine a", "remote-2"}, {"user", "machine a", "home-1"},
		{"remote/user", "machine a", "remote-2"}, {"user", "machine b", "home-3"},
	} {
		if err := os.WriteFile(file, []byte(step.machine), 0600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := execCredential(t.Context(), api{url: server.URL, client: server.Client()}, step.name, &out, io.Discard); err != nil || !strings.Contains(out.String(), `"`+step.want+`"`) {
			t.Errorf("%s on %s: %s, want %s: %v", step.name, step.machine, out.String(), step.want, err)
		}
	}
	os.Remove(file)
	if execCredential(t.Context(), api{url: server.URL, client: server.Client()}, "user", io.Discard, io.Discard) == nil {
		t.Error("used the cache without a machine file")
	}
	t.Setenv("LOFN_MACHINE_FILE", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	config, _ := os.UserConfigDir()
	if err := errors.Join(os.MkdirAll(filepath.Join(config, "lofn"), 0700), os.WriteFile(filepath.Join(config, "lofn", "machine.json"), []byte("machine a"), 0600)); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := execCredential(t.Context(), api{url: server.URL, client: server.Client()}, "user", &out, io.Discard); err != nil || !strings.Contains(out.String(), `"home-1"`) {
		t.Errorf("Lofn's default file: %s %v", out.String(), err)
	}
}

func TestLofnDiagnostic(t *testing.T) {
	fakeLofn(t, "echo 'machine not enrolled' >&2; exit 1")
	var notice bytes.Buffer
	err := execCredential(t.Context(), api{}, "user", io.Discard, &notice)
	if err == nil || !strings.Contains(notice.String(), "machine not enrolled") {
		t.Fatalf("missing Lofn diagnostic: %v", err)
	}
}

func TestPollAfterLofnFailure(t *testing.T) {
	fakeLofn(t, "echo access-a")
	f := setup(t)
	auth := f.a.auth.issuer.client.Transport.(memory)
	var calls int
	f.a.auth.issuer.client.Transport = memory{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 2 {
			http.Error(w, "unavailable", 500)
			return
		}
		auth.ServeHTTP(w, r)
	})}
	start(t, f.b)
	done := make(chan error, 1)
	a := memoryAPI(t, f.a)
	go func() { done <- execCredential(t.Context(), a, "operator", io.Discard, io.Discard) }()
	eventually(t, func() bool { return f.telegram.sent() == 1 })
	f.telegram.approve(0)
	if err := <-done; err != nil || calls < 3 || f.issued.Load() != 1 {
		t.Fatalf("polls after creation: %d, issued: %d, error: %v", calls-1, f.issued.Load(), err)
	}
	if err := execCredential(t.Context(), a, "missing/operator", io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "such as remote/operator") {
		t.Errorf("unknown target: %v", err)
	}
}
