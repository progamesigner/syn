package syn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log"
	"sync"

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

	"github.com/progamesigner/syn/internal/config"
	"github.com/progamesigner/syn/internal/sealed"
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
	return api{url: "https://api.test", keyFile: keyFile(t, "test-key"), client: &http.Client{Transport: memory{h}}}
}

func settings(t *testing.T) config.Server {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(jose.JSONWebKey{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	once, err := sealed.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	sealing, err := once.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	c := config.Server{URL: "https://syn.example.com", Issuer: "https://auth.example.com", PrivateKey: string(raw), DatabaseURL: "invalid",
		Targets: []config.Target{{Tenant: "tenant", Kind: "kubernetes", Name: "dev", Credential: "service_account", AccountNamespace: "accounts", Namespace: "workloads", Roles: []string{"user", "operator"}}}}
	c.Telegram.TokenFile, c.Tenants = keyFile(t, testToken), []config.Tenant{{ID: "tenant", ChatID: testChat, UserID: testUser}}
	c.Sealing.KID, c.Sealing.PrivateKey = "test", base64.RawURLEncoding.EncodeToString(sealing)
	return c
}

func TestConfiguration(t *testing.T) {
	for name, change := range map[string]func(*config.Server){
		"invalid JWK":         func(c *config.Server) { c.PrivateKey = "{}" },
		"malformed token":     func(c *config.Server) { c.Telegram.TokenFile = keyFile(t, testToken+"/../x") },
		"invalid sealing key": func(c *config.Server) { c.Sealing.PrivateKey = "short" },
	} {
		c := settings(t)
		change(&c)
		if _, err := newBroker(c, api{}); err == nil || strings.Contains(err.Error(), "synthetic-token") {
			t.Errorf("%s: %v", name, err)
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

// setup starts two replicas. Each can change its own copy of the settings.
func setup(t *testing.T, change ...func(*config.Server)) *fixture {
	f := &fixture{telegram: newFakeTelegram(t)}
	c := settings(t)
	c.DatabaseURL = testDatabase(t)
	var key jose.JSONWebKey
	if err := json.Unmarshal([]byte(c.PrivateKey), &key); err != nil {
		t.Fatal(err)
	}
	var seen sync.Map
	auth := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, err := jwt.ParseSigned(r.FormValue("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
		var claimed jwt.Claims
		if r.Method != "POST" || r.URL.Path != "/oauth/introspect" || r.FormValue("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || err != nil || token.Claims(key.Public(), &claimed) != nil ||
			claimed.Issuer != c.URL || claimed.Subject != claimed.Issuer || !claimed.Audience.Contains(c.Issuer) || claimed.ID == "" || claimed.Expiry.Time().Sub(claimed.IssuedAt.Time()) != 30*time.Second {
			t.Error("bad assertion")
			w.WriteHeader(401)
			return
		}
		if _, dup := seen.LoadOrStore(claimed.ID, true); dup {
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
	replica := func(i int) *broker {
		c := c
		if i < len(change) {
			change[i](&c)
		}
		b, err := newBroker(c, k)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { b.db.Close() })
		b.channel = f.telegram.channel()
		b.auth.issuer.client.Transport = memory{auth}
		return b
	}
	f.a, f.b = replica(0), replica(1)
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
	if err := f.a.db.QueryRow("SELECT json_agg(request)::text FROM request").Scan(&dump); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"secret-credential", "access-a", "access-b", "test-key", testToken, "client_assertion"} {
		if strings.Contains(dump+logs.String(), secret) {
			t.Fatal("secret in log or database")
		}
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
	f.fail.Store(true)
	w = post(f.b, "access-a", "/v1/requests", request{ID: uuid.New(), Item: "user"})
	if w.Code != 502 || !strings.Contains(logs.String(), "HTTP 500") || strings.Contains(logs.String(), "secret-credential") {
		t.Error("missing or unsafe issuance diagnostic")
	}
	logs.Reset()
	requestError(httptest.NewRecorder(), context.DeadlineExceeded)
	if !strings.Contains(logs.String(), context.DeadlineExceeded.Error()) {
		t.Error("missing database diagnostic")
	}
}
