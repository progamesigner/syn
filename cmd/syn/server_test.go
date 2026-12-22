package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testAPI(t *testing.T, h http.Handler) api {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte("test-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return api{s.URL, file, s.Client()}
}

func TestCredentialFlow(t *testing.T) {
	for _, scenario := range []string{"user", "approve", "reject", "text", "wrong-account", "changed-id", "changed-prompt", "missing-index", "expired", "cancelled", "failed", "offline", "overlong", "kube-error"} {
		t.Run(scenario, func(t *testing.T) {
			role := "operator"
			seconds := 1800
			if scenario == "user" {
				role = "user"
				seconds = 3600
			}
			var issued, asked atomic.Int32
			k := testAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				issued.Add(1)
				if r.URL.Path != "/api/v1/namespaces/default/serviceaccounts/"+role+"/token" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test-key" {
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
			const id = "12345678-1234-1234-1234-123456789012"
			const account = "12345678-1234-1234-1234-123456789013"
			expiry := time.Now().Add(time.Minute)
			var prompt atomic.Value
			h := testAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scenario == "offline" {
					http.Error(w, "sensitive", 503)
					return
				}
				row := map[string]any{"kind": "options", "id": id, "account_id": account, "expires_at": expiry, "status": "pending", "delivery_status": "pending"}
				if r.Method == "POST" {
					asked.Add(1)
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Error(err)
						return
					}
					key := r.Header.Get("Idempotency-Key")
					if r.URL.Path != "/v1/interactions" || body["account"] != "owner" || body["free_text"] != false || key == "" || !strings.Contains(body["prompt"].(string), key) {
						t.Error("unbound request")
					}
					prompt.Store(body["prompt"])
					w.WriteHeader(201)
				} else if r.Method == "PUT" {
					if scenario != "changed-id" || r.URL.Path != "/v1/interactions/"+id+"/cancellation" {
						t.Error("unexpected cancellation")
					}
					fmt.Fprint(w, "{}")
					return
				} else {
					if r.URL.RequestURI() != "/v1/interactions/"+id+"?wait=25" {
						t.Error("unexpected poll")
					}
					row["delivery_status"] = "sent"
					row["resolved_by_account_id"] = account
					row["status"] = "resolved"
					answer := map[string]any{"index": 0, "via": "button", "value": "approve"}
					row["response"] = answer
					switch scenario {
					case "reject":
						answer["index"] = 1
						answer["value"] = "deny"
					case "text":
						answer["via"] = "text"
					case "wrong-account":
						row["resolved_by_account_id"] = id
					case "changed-id":
						row["id"] = account
					case "missing-index":
						delete(answer, "index")
					case "expired":
						row["expires_at"] = time.Now().Add(-time.Minute)
					case "cancelled":
						row["status"] = "cancelled"
					case "failed":
						row["delivery_status"] = "failed"
					}
				}
				row["prompt"] = prompt.Load()
				if scenario == "changed-prompt" && r.Method == "GET" {
					row["prompt"] = "other"
				}
				json.NewEncoder(w).Encode(row)
			}))
			client := testAPI(t, &broker{clientKey: "test-key", approval: huginn{api: h, account: "owner", channel: "telegram", chat: "chat", namespace: "default", cluster: "dev"}, issuer: kubernetes{k, "default"}})
			var out bytes.Buffer
			err := execCredential(t.Context(), client, role, &out, io.Discard)
			ok := scenario == "user" || scenario == "approve"
			if (err == nil) != ok {
				t.Fatalf("unexpected result: %v", err)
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
			want := int32(0)
			if ok || scenario == "overlong" || scenario == "kube-error" {
				want = 1
			}
			if issued.Load() != want {
				t.Fatalf("issued %d, want %d", issued.Load(), want)
			}
			if (scenario == "user" && asked.Load() != 0) || (scenario == "approve" && asked.Load() != 1) {
				t.Error("approval count")
			}
		})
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
