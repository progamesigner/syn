package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type lofn struct {
	issuer          api
	service, tenant string
	signer          jose.Signer
}

func newLofn(env func(string) string) (lofn, error) {
	issuer, err := newAPI(env("SYN_ISSUER"), "", "")
	if err != nil {
		return lofn{}, err
	}
	service := env("SYN_URL")
	if _, err = newAPI(service, "", ""); err != nil {
		return lofn{}, err
	}
	var key jose.JSONWebKey
	if json.Unmarshal([]byte(env("SYN_PRIVATE_KEY")), &key) != nil {
		return lofn{}, errors.New("invalid SYN_PRIVATE_KEY")
	}
	k, ok := key.Key.(*ecdsa.PrivateKey)
	if !ok || !key.Valid() || k.Curve != elliptic.P256() {
		return lofn{}, errors.New("expected a private P-256 JWK")
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, new(jose.SignerOptions).WithType("client-authentication+jwt"))
	return lofn{issuer, service, env("SYN_TENANT"), signer}, err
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
		log.Printf("Lofn: sign assertion: %v", err)
		return machine{}, 503
	}
	form := url.Values{"token": {token}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
	req, err := http.NewRequestWithContext(ctx, "POST", l.issuer.url+"/oauth/introspect", strings.NewReader(form.Encode()))
	if err != nil {
		log.Printf("Lofn: build introspection request: %v", err)
		return machine{}, 503
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := l.issuer.client.Do(req)
	if err != nil {
		log.Printf("Lofn: introspection: %v", connectionError(err))
		return machine{}, 503
	}
	defer resp.Body.Close()
	var result struct {
		machine
		Active      *bool
		Kind, Scope string
	}
	if resp.StatusCode != 200 {
		log.Printf("Lofn: introspection returned HTTP %d", resp.StatusCode)
		return machine{}, 503
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		log.Printf("Lofn: read introspection response: %v", connectionError(err))
		return machine{}, 503
	}
	if err := json.Unmarshal(body, &result); err != nil {
		log.Printf("Lofn: decode introspection response: %v", err)
		return machine{}, 503
	}
	if result.Active == nil {
		log.Print("Lofn: missing active flag")
		return machine{}, 503
	}
	if !*result.Active {
		return machine{}, 401
	}
	if result.Kind != "instance" || result.Tenant != l.tenant || result.Sub == "" || result.Name == "" || !slices.Contains(strings.Split(result.Scope, " "), "syn") {
		return machine{}, 403
	}
	return result.machine, 0
}
