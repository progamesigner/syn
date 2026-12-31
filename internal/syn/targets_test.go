package syn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/progamesigner/syn/internal/config"
)

func newJWK(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(jose.JSONWebKey{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// twoTenants puts home first for tenant, or remote if reversed.
func twoTenants(t *testing.T) (ordered, reversed func(*config.Server)) {
	a, b := newJWK(t), newJWK(t)
	ordered = func(c *config.Server) {
		c.TokenIssuer = "https://id.example.com"
		c.Tenants = []config.Tenant{
			{ID: "tenant", ChatID: testChat, UserID: testUser, SigningKeys: []string{a}},
			{ID: "other", ChatID: otherChat, UserID: otherUser, SigningKeys: []string{b}},
		}
		remote := c.Targets[0]
		remote.Name, remote.Credential = "remote", "signed"
		foreign := remote
		foreign.Tenant = "other"
		c.Targets = []config.Target{c.Targets[0], remote, foreign}
	}
	return ordered, func(c *config.Server) { ordered(c); slices.Reverse(c.Targets) }
}

func fetchDoc(t *testing.T, b *broker, path string, out any) {
	t.Helper()
	w := httptest.NewRecorder()
	b.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != 200 || w.Header().Get("Cache-Control") != "" || strings.Contains(w.Body.String(), `"d"`) || json.Unmarshal(w.Body.Bytes(), out) != nil {
		t.Fatalf("%s: HTTP %d %s", path, w.Code, w.Body)
	}
}

// verified checks a token as a target would, with the keys that the tenant publishes.
func verified(t *testing.T, b *broker, tenant string, w *httptest.ResponseRecorder) (jwt.Claims, []string) {
	t.Helper()
	var c credential
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &c) != nil {
		t.Fatalf("HTTP %d %s", w.Code, w.Body)
	}
	token, err := jwt.ParseSigned(c.Token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var keys jose.JSONWebKeySet
	fetchDoc(t, b, "/"+tenant+"/jwks", &keys)
	var claims jwt.Claims
	var extra struct {
		Groups []string `json:"groups"`
	}
	if err = token.Claims(keys, &claims, &extra); err != nil {
		t.Fatal(err)
	}
	if !claims.Expiry.Time().Equal(c.Expiration) {
		t.Error("wrong expiration")
	}
	return claims, extra.Groups
}

func TestSignedToken(t *testing.T) {
	ordered, _ := twoTenants(t)
	next := newJWK(t)
	f := setup(t, ordered, func(c *config.Server) {
		ordered(c)
		c.Tenants[0].SigningKeys = []string{next, c.Tenants[0].SigningKeys[0]}
	})
	var doc struct {
		Issuer string
		JWKS   string `json:"jwks_uri"`
	}
	fetchDoc(t, f.a, "/tenant/.well-known/openid-configuration", &doc)
	if doc.Issuer != "https://id.example.com/tenant" || doc.JWKS != doc.Issuer+"/jwks" {
		t.Errorf("wrong discovery document %+v", doc)
	}
	r := operator()
	r.Item, r.Code, r.Target = "user", "", "remote"
	w := post(f.a, "access-a", "/v1/requests", r)
	// The replica that signs with the next key still publishes the one before.
	for _, b := range []*broker{f.a, f.b} {
		claims, groups := verified(t, b, "tenant", w)
		if claims.Issuer != doc.Issuer || !slices.Equal(claims.Audience, []string{"remote"}) || claims.Subject != "user/ins_a" || claims.ID != r.ID.String() ||
			!slices.Equal(groups, []string{"user"}) || claims.Expiry.Time().Sub(claims.IssuedAt.Time()) != time.Hour {
			t.Errorf("wrong claims %+v %v", claims, groups)
		}
	}
	r = operator()
	r.Item, r.Code, r.Target = "user", "", "remote"
	verified(t, f.b, "tenant", post(f.b, "access-a", "/v1/requests", r))
	if f.issued.Load() != 0 {
		t.Error("used a service account")
	}
}

func TestTenantApproval(t *testing.T) {
	ordered, _ := twoTenants(t)
	f := setup(t, ordered, ordered)
	r := operator()
	expect(t, f.a, "foreign", r, 400)
	r.Target = "dev"
	expect(t, f.a, "foreign", r, 400)
	r.Target = "remote"
	expect(t, f.a, "foreign", r, 200)
	start(t, f.a)
	eventually(t, func() bool { return f.telegram.sent() == 1 })
	c := f.telegram.card(0)
	f.telegram.press(pressed{testUser, testChat, c.message, c.deny})
	f.telegram.press(pressed{testUser, otherChat, c.message, c.deny})
	f.telegram.press(pressed{otherUser, otherChat, c.message, c.approve})
	eventually(t, func() bool { return len(f.telegram.edited()) == 1 })
	if post(f.b, "access-a", path(r), nil).Code != 404 {
		t.Error("another tenant collected")
	}
	claims, groups := verified(t, f.b, "other", post(f.b, "foreign", path(r), nil))
	if claims.Issuer != "https://id.example.com/other" || claims.Subject != "operator/ins_a" || !slices.Equal(groups, []string{"operator"}) || claims.Expiry.Time().Sub(claims.IssuedAt.Time()) != 30*time.Minute {
		t.Errorf("wrong claims %+v %v", claims, groups)
	}
}

func TestStoredTarget(t *testing.T) {
	ordered, reversed := twoTenants(t)
	for name, c := range map[string]struct {
		target, card string
		old          bool // v0.4.0 stored the request
		signed       bool
	}{
		"default":        {"", "dev", false, false},
		"named":          {"remote", "remote", false, true},
		"v0.4.0 replica": {"", "dev", true, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t, ordered, reversed)
			r := operator()
			r.Target = c.target
			expect(t, f.a, "access-a", r, 200)
			if c.old {
				if _, err := f.a.db.Exec("UPDATE request SET target=NULL"); err != nil {
					t.Fatal(err)
				}
			}
			expect(t, f.a, "access-a", r, 200)
			expect(t, f.b, "access-a", r, 200)
			changed := r
			changed.Target = "remote"
			if c.signed {
				changed.Target = "dev"
			}
			expect(t, f.b, "access-a", changed, 409)
			start(t, f.b)
			eventually(t, func() bool { return f.telegram.sent() == 1 })
			if text := f.telegram.card(0).text; !strings.Contains(text, "Kubernetes "+c.card+" ") {
				t.Errorf("wrong target on the card: %s", text)
			}
			f.telegram.approve(0)
			eventually(t, func() bool { return len(f.telegram.edited()) == 1 })
			targets := f.b.targets
			userOnly := slices.Clone(targets)
			for i := range userOnly {
				userOnly[i].Roles = []string{"user"}
			}
			for _, f.b.targets = range [][]config.Target{nil, userOnly} {
				if post(f.b, "access-a", path(r), nil).Code != 503 {
					t.Error("issued for a target or role that is not configured")
				}
			}
			f.b.targets = targets
			w := post(f.b, "access-a", path(r), nil)
			if w.Code != 200 || c.signed != (f.issued.Load() == 0) {
				t.Errorf("HTTP %d, TokenRequests %d", w.Code, f.issued.Load())
			}
		})
	}
}
