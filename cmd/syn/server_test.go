package main

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func keyFile(t *testing.T, key string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func memoryAPI(t *testing.T, h http.Handler) api {
	t.Helper()
	return api{"https://api.test", keyFile(t, "test-key"), &http.Client{Transport: memory{h}}}
}

func TestCredentialFlow(t *testing.T) {
	for _, scenario := range []string{"user", "operator", "overlong", "kube-error"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				role, seconds := "operator", 1800
				if scenario == "user" {
					role, seconds = "user", 3600
				}
				var issued atomic.Int32
				var lock fakeLease
				k := memoryAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == leasePath {
						lock.ServeHTTP(w, r)
						return
					}
					issued.Add(1)
					if r.URL.Path != "/api/v1/namespaces/accounts/serviceaccounts/"+role+"/token" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test-key" {
						t.Error("wrong TokenRequest target")
					}
					var body struct {
						Kind, APIVersion string
						Spec             struct{ ExpirationSeconds int }
					}
					if json.NewDecoder(r.Body).Decode(&body) != nil || body.Kind != "TokenRequest" || body.APIVersion != "authentication.k8s.io/v1" || body.Spec.ExpirationSeconds != seconds {
						t.Error("wrong token request")
					}
					if scenario == "kube-error" {
						http.Error(w, "sensitive", 500)
						return
					}
					expiry := time.Now().Add(time.Duration(seconds) * time.Second)
					if scenario == "overlong" {
						expiry = expiry.Add(time.Hour)
					}
					json.NewEncoder(w).Encode(map[string]any{"status": credential{"short-lived", expiry}})
				}))
				f := newFakeTelegram(t)
				b := configured(t, k, nil)
				b.approval.notifier, b.approval.verifier = f.channel(), f.channel()
				var out bytes.Buffer
				done := make(chan error, 1)
				go func() { done <- execCredential(t.Context(), memoryAPI(t, b), role, &out, io.Discard) }()
				synctest.Wait()
				if role == "operator" {
					if !strings.Contains(f.card(0).text, "namespace workloads") {
						t.Errorf("card %q", f.card(0).text)
					}
					f.approve(0)
				}
				err := <-done
				ok := scenario == "user" || scenario == "operator"
				if (err == nil) != ok || issued.Load() != 1 {
					t.Fatalf("unexpected result: %v issued %d", err, issued.Load())
				}
				if ok {
					var doc struct {
						APIVersion, Kind string
						Status           credential
					}
					if json.Unmarshal(out.Bytes(), &doc) != nil || doc.APIVersion != "client.authentication.k8s.io/v1" || doc.Kind != "ExecCredential" || doc.Status.Token != "short-lived" || !doc.Status.Expiration.After(time.Now()) {
						t.Fatal("invalid ExecCredential")
					}
				} else if out.Len() != 0 || strings.Contains(err.Error(), "sensitive") {
					t.Error("leaked output")
				}
				if role == "user" && f.sent() != 0 {
					t.Error("user needed approval")
				}
			})
		})
	}
}

func settings(t *testing.T) map[string]string {
	return map[string]string{
		"SYN_CLUSTER": "dev", "SYN_ACCOUNT_NAMESPACE": "accounts", "SYN_TARGET_NAMESPACE": "workloads",
		"SYN_CLIENT_KEY_FILE": keyFile(t, "test-key"+strings.Repeat("x", 32)),
		"TELEGRAM_TOKEN_FILE": keyFile(t, testToken), "TELEGRAM_CHAT_ID": "-1001234567890", "TELEGRAM_USER_ID": "4242",
	}
}

func configured(t *testing.T, k api, change map[string]string) *broker {
	t.Helper()
	env := settings(t)
	maps.Copy(env, change)
	b, err := newBroker(func(k string) string { return env[k] }, k, "syn-system")
	if err != nil {
		t.Fatal(err)
	}
	b.clientKey = "test-key"
	return b
}

func TestConfiguration(t *testing.T) {
	b := configured(t, api{}, nil)
	ch, ok := b.approval.notifier.(telegram)
	if !ok || b.approval.verifier != verifier(ch) || ch.url != "https://api.telegram.org" || ch.token != testToken || ch.chat != testChat || ch.user != testUser {
		t.Error("wrong Telegram channel")
	}
	b = configured(t, api{}, map[string]string{"SYN_ACCOUNT_NAMESPACE": "", "SYN_TARGET_NAMESPACE": ""})
	if b.issuer.(kubernetes).namespace != "default" || b.approval.namespace != "default" {
		t.Error("wrong default namespaces")
	}
	b = configured(t, api{}, map[string]string{"SYN_LEASE_NAME": "other"})
	if b.approval.lease.path != "/apis/coordination.k8s.io/v1/namespaces/syn-system/leases/other" {
		t.Error("wrong Lease")
	}
	for name, change := range map[string]map[string]string{
		"no cluster":            {"SYN_CLUSTER": ""},
		"no chat":               {"TELEGRAM_CHAT_ID": ""},
		"chat name":             {"TELEGRAM_CHAT_ID": "@group"},
		"zero chat":             {"TELEGRAM_CHAT_ID": "0"},
		"no user":               {"TELEGRAM_USER_ID": ""},
		"user is a chat":        {"TELEGRAM_USER_ID": "-4242"},
		"no token":              {"TELEGRAM_TOKEN_FILE": ""},
		"malformed token":       {"TELEGRAM_TOKEN_FILE": keyFile(t, testToken+"/../x")},
		"short client key":      {"SYN_CLIENT_KEY_FILE": keyFile(t, "short")},
		"bad account namespace": {"SYN_ACCOUNT_NAMESPACE": "a/b"},
		"bad target namespace":  {"SYN_TARGET_NAMESPACE": "a b"},
	} {
		env := settings(t)
		maps.Copy(env, change)
		if _, err := newBroker(func(k string) string { return env[k] }, api{}, "syn-system"); err == nil || strings.Contains(err.Error(), "synthetic-token") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRejectInvalidRequests(t *testing.T) {
	for _, tc := range []struct {
		key, body string
		code      int
	}{
		{"wrong", `{"role":"user"}`, 401},
		{"test", `{"role":"admin"}`, 400},
		{"test", `{"role":"user","namespace":"other"}`, 400},
		{"test", `{"role":"user"}{}`, 400},
	} {
		req := httptest.NewRequest("POST", "/v1/credentials", strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+tc.key)
		w := httptest.NewRecorder()
		(&broker{clientKey: "test"}).ServeHTTP(w, req)
		if w.Code != tc.code || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("unexpected status %d", w.Code)
		}
	}
}

func TestRequiresTLS(t *testing.T) {
	for _, url := range []string{"http://example.org", "https://user@example.org", "https://example.org?key=bad"} {
		if _, err := newAPI(url, "", ""); err == nil {
			t.Error("accepted malformed endpoint")
		}
	}
}
