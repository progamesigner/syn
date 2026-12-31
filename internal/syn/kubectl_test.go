package syn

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
	"testing"
	"time"
)

func TestKubectl(t *testing.T) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("kubectl unavailable")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "syn")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/syn").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	lofn := write("lofn", []byte(`#!/bin/sh
[ "$1" = token ] && [ "$2" = "$SYN_URL" ] || exit 1
echo fake-access
`))
	if err := os.Chmod(lofn, 0700); err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"user", "operator"} {
		t.Run(role, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/requests":
					var req request
					if r.Header.Get("Authorization") != "Bearer fake-access" || json.NewDecoder(r.Body).Decode(&req) != nil || req.Item != role || (role == "operator") != (req.Code != "") {
						http.Error(w, "wrong request", 400)
						return
					}
					if role == "operator" {
						fmt.Fprint(w, `{"status":"pending"}`)
						return
					}
					json.NewEncoder(w).Encode(credential{"fake-" + role, time.Now().Add(time.Minute)})
				case "/probe":
					if r.Header.Get("Authorization") != "Bearer fake-"+role {
						http.Error(w, "wrong token", 401)
						return
					}
					fmt.Fprint(w, "ok")
				default:
					if role == "operator" && strings.HasPrefix(r.URL.Path, "/v1/requests/") && strings.HasSuffix(r.URL.Path, "/credential") && r.Header.Get("Authorization") == "Bearer fake-access" {
						json.NewEncoder(w).Encode(credential{"fake-" + role, time.Now().Add(time.Minute)})
						return
					}
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
			file := write("config", fmt.Appendf(nil, `apiVersion: v1
kind: Config
clusters:
- name: test
  cluster:
    server: %q
    certificate-authority: %q
contexts:
- name: test
  context: {cluster: test, user: syn}
current-context: test
users:
- name: syn
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: %q
      interactiveMode: Never
      args: [credential, %s]
`, server.URL, ca, bin, role))
			cmd := exec.CommandContext(t.Context(), kubectl, "--kubeconfig", file, "get", "--raw", "/probe")
			cmd.Env = []string{"HOME=" + dir, "PATH=" + dir, "SYN_URL=" + server.URL, "SYN_CA_FILE=" + ca, "LOFN_MACHINE_FILE=" + filepath.Join(dir, "lofn")}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil || string(out) != "ok" {
				t.Fatalf("kubectl: %v %s %s", err, out, stderr.String())
			}
			if (role == "operator") != strings.Contains(stderr.String(), "confirmation code") {
				t.Errorf("stderr: %q", stderr.String())
			}
		})
	}
}
