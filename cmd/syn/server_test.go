package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"log"
	"sync"

	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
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

func settings(t *testing.T) map[string]string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(jose.JSONWebKey{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"SYN_PRIVATE_KEY": string(raw), "SYN_TENANT": "tenant", "SYN_DATABASE_URL": "invalid", "SYN_ISSUER": "https://auth.example.com", "SYN_URL": "https://syn.example.com",
		"SYN_CLUSTER": "dev", "SYN_ACCOUNT_NAMESPACE": "accounts", "SYN_TARGET_NAMESPACE": "workloads",
		"SYN_CLIENT_KEY_FILE": keyFile(t, "test-key"+strings.Repeat("x", 32)),
		"TELEGRAM_TOKEN_FILE": keyFile(t, testToken), "TELEGRAM_CHAT_ID": "-1001234567890", "TELEGRAM_USER_ID": "4242",
	}
}

func TestConfiguration(t *testing.T) {
	for name, change := range map[string]map[string]string{
		"no tenant":             {"SYN_TENANT": ""},
		"invalid JWK":           {"SYN_PRIVATE_KEY": "{}"},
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
		if _, err := newBroker(t.Context(), func(k string) string { return env[k] }, api{}); err == nil || strings.Contains(err.Error(), "synthetic-token") {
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
		{"test", `{"role":"admin"}`, 403},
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

func captureLog(t *testing.T) *bytes.Buffer {
	var out bytes.Buffer
	old := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(old) })
	return &out
}

type fixture struct {
	a, b          *broker
	telegram      *fakeTelegram
	revoked, fail atomic.Bool
	issued        atomic.Int32
}

func setup(t *testing.T) *fixture {
	f := &fixture{telegram: newFakeTelegram(t)}
	env := settings(t)
	env["SYN_DATABASE_URL"] = testDatabase(t)
	var key jose.JSONWebKey
	if err := json.Unmarshal([]byte(env["SYN_PRIVATE_KEY"]), &key); err != nil {
		t.Fatal(err)
	}
	var seen sync.Map
	auth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := jwt.ParseSigned(r.FormValue("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
		var c jwt.Claims
		if r.Method != "POST" || r.URL.Path != "/oauth/introspect" || r.FormValue("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || err != nil || token.Claims(key.Public(), &c) != nil ||
			c.Issuer != env["SYN_URL"] || c.Subject != c.Issuer || !c.Audience.Contains(env["SYN_ISSUER"]) || c.ID == "" || c.Expiry.Time().Sub(c.IssuedAt.Time()) != 30*time.Second {
			t.Error("bad assertion")
			w.WriteHeader(401)
			return
		}
		if _, dup := seen.LoadOrStore(c.ID, true); dup {
			t.Error("reused assertion")
		}
		id := r.FormValue("token")
		claims := map[string]any{"active": id != "access-a" || !f.revoked.Load(), "tenant": "tenant", "sub": "ins_a", "name": "desk", "scope": "read syn", "kind": "instance"}
		switch id {
		case "access-b":
			claims["sub"] = "ins_b"
			claims["name"] = "laptop"
		case "foreign":
			claims["tenant"] = "other"
		case "agent", "user":
			claims["kind"] = id
		case "scope":
			claims["scope"] = "async syn-other"
		case "access-a":
		default:
			claims["active"] = false
		}
		json.NewEncoder(w).Encode(claims)
	})
	k := memoryAPI(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Spec struct{ ExpirationSeconds int }
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("invalid TokenRequest")
		}
		role := "user"
		if body.Spec.ExpirationSeconds == 1800 {
			role = "operator"
		} else if body.Spec.ExpirationSeconds != 3600 {
			t.Error("bad lifetime")
		}
		if r.Method != "POST" || r.URL.Path != "/api/v1/namespaces/accounts/serviceaccounts/"+role+"/token" {
			t.Error("wrong account")
		}
		f.issued.Add(1)
		if f.fail.Load() {
			http.Error(w, "secret-credential", 500)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"status": credential{"secret-credential", time.Now().Add(time.Duration(body.Spec.ExpirationSeconds) * time.Second)}})
	}))
	replica := func() *broker {
		b, err := newBroker(t.Context(), func(k string) string { return env[k] }, k)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(b.db.Close)
		b.channel = f.telegram.channel()
		b.auth.issuer.client.Transport = memory{auth}
		return b
	}
	f.a, f.b = replica(), replica()
	return f
}

func post(b *broker, token, path string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	b.ServeHTTP(w, r)
	return w
}

func expect(t *testing.T, b *broker, token string, r request, want int) {
	t.Helper()
	w := post(b, token, "/v1/requests", r)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: HTTP %d, want %d", r.Item, w.Code, want)
	}
}

func TestIdentity(t *testing.T) {
	logs := captureLog(t)
	f := setup(t)
	r := request{ID: uuid.New(), Item: "user"}
	for _, token := range []string{"foreign", "agent", "user", "scope"} {
		expect(t, f.a, token, r, 403)
	}
	expect(t, f.a, "access-a", r, 200)
	expect(t, f.b, "access-a", r, 200)
	expect(t, f.b, "access-b", r, 404)
	if post(f.b, "access-a", "/v1/requests/"+r.ID.String()+"/credential", nil).Code != 409 {
		t.Fatal("user credential reused")
	}
	f.revoked.Store(true)
	r.ID = uuid.New()
	expect(t, f.b, "access-a", r, 401)
	expect(t, f.a, "access-b", r, 200)
	if f.issued.Load() != 2 {
		t.Fatal("unexpected issuance")
	}
	var dump string
	if err := f.a.db.QueryRow(context.Background(), "SELECT json_agg(request)::text FROM request").Scan(&dump); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-credential", "access-a", "access-b", "test-key", testToken, "client_assertion"} {
		if strings.Contains(dump+logs.String(), secret) {
			t.Fatal("secret in log or database")
		}
	}
}

func TestLegacyUserOnly(t *testing.T) {
	f := setup(t)
	for _, role := range []string{"user", "operator"} {
		w := post(f.a, f.a.clientKey, "/v1/credentials", map[string]string{"role": role})
		if role == "user" && w.Code != 200 || role == "operator" && w.Code != 403 {
			t.Errorf("%s: %d", role, w.Code)
		}
	}
	f.b.clientKey = ""
	if post(f.b, f.a.clientKey, "/v1/credentials", nil).Code != 404 || f.issued.Load() != 1 {
		t.Error("legacy route")
	}
}

func TestFailureLogs(t *testing.T) {
	logs := captureLog(t)
	f := setup(t)
	f.a.auth.issuer.client.Transport = memory{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, r.FormValue("token")+r.FormValue("client_assertion"), 500)
	})}
	w := post(f.a, "access-a", "/v1/requests", operator())
	if w.Code != 503 || !strings.Contains(logs.String(), "500") || strings.Contains(logs.String(), "access-a") || strings.Contains(logs.String(), "eyJ") {
		t.Error("missing or unsafe introspection diagnostic")
	}
	logs.Reset()
	requestError(httptest.NewRecorder(), context.DeadlineExceeded)
	if !strings.Contains(logs.String(), context.DeadlineExceeded.Error()) {
		t.Error("missing database diagnostic")
	}
}
