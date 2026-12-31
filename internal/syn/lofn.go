package syn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/progamesigner/syn/internal/config"
)

type lofn struct {
	issuer  api
	service string
	tenants map[string]config.Tenant
	signer  jose.Signer
}

func newLofn(c config.Server) (lofn, error) {
	issuer, err := newAPI(c.Issuer, "", "")
	if err != nil {
		return lofn{}, err
	}
	service := c.URL
	if _, err = newAPI(service, "", ""); err != nil {
		return lofn{}, err
	}
	key, err := parseJWK(c.PrivateKey)
	if err != nil {
		return lofn{}, err
	}
	tenants := map[string]config.Tenant{}
	for _, t := range c.Tenants {
		tenants[t.ID] = t
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, new(jose.SignerOptions).WithType("client-authentication+jwt"))
	return lofn{issuer, service, tenants, signer}, err
}

func parseJWK(raw string) (jose.JSONWebKey, error) {
	var key jose.JSONWebKey
	if json.Unmarshal([]byte(raw), &key) != nil {
		return key, errors.New("invalid private JWK")
	}
	k, ok := key.Key.(*ecdsa.PrivateKey)
	if !ok || !key.Valid() || k.Curve != elliptic.P256() {
		return key, errors.New("expected a private P-256 JWK")
	}
	return key, nil
}

func (l lofn) authenticate(ctx context.Context, header string) (machine, int) {
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || token == "" {
		return machine{}, 401
	}
	now := time.Now()
	assertion, err := jwt.Signed(l.signer).Claims(map[string]any{
		"iss": l.service, "sub": l.service, "aud": l.issuer.url, "jti": rand.Text(),
		"iat": now.Unix(), "exp": now.Add(30 * time.Second).Unix(),
	}).Serialize()
	if err != nil {
		slog.Error("Lofn: sign assertion", "error", err)
		return machine{}, 503
	}
	form := url.Values{"token": {token}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, "POST", l.issuer.url+"/oauth/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		slog.Error("Lofn: build introspection request", "error", err)
		return machine{}, 503
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := l.issuer.client.Do(req)
	if err != nil {
		slog.Error("Lofn: introspection", "error", connectionError(err))
		return machine{}, 503
	}
	defer resp.Body.Close()
	var result struct {
		machine
		Active      *bool
		Kind, Scope string
	}
	if resp.StatusCode != 200 {
		slog.Error("Lofn: introspection refused", "status", resp.StatusCode)
		return machine{}, 503
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		slog.Error("Lofn: read introspection response", "error", connectionError(err))
		return machine{}, 503
	}
	if err := json.Unmarshal(body, &result); err != nil {
		slog.Error("Lofn: decode introspection response", "error", err)
		return machine{}, 503
	}
	if result.Active == nil {
		slog.Error("Lofn: missing active flag")
		return machine{}, 503
	}
	if !*result.Active {
		return machine{}, 401
	}
	if _, ok := l.tenants[result.Tenant]; result.Kind != "instance" || !ok || result.Sub == "" || result.Name == "" || !slices.Contains(strings.Split(result.Scope, " "), "syn") {
		return machine{}, 403
	}
	return result.machine, 0
}
