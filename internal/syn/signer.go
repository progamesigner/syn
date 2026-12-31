package syn

import (
	"crypto"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/progamesigner/syn/internal/config"
)

// signer issues tokens for one tenant.
type signer struct {
	issuer string
	key    jose.Signer
}

// newSigner signs with the tenant's first key and publishes them all.
func newSigner(routes *http.ServeMux, base string, t config.Tenant) (signer, error) {
	b, err := newAPI(base, "", "")
	if err != nil {
		return signer{}, err
	}
	s := signer{issuer: b.url + "/" + t.ID}
	var public jose.JSONWebKeySet
	for i, raw := range t.SigningKeys {
		key, err := parseJWK(raw)
		if err != nil {
			return s, err
		}
		id, err := key.Thumbprint(crypto.SHA256)
		if err != nil {
			return s, err
		}
		key.KeyID, key.Algorithm, key.Use = base64.RawURLEncoding.EncodeToString(id), string(jose.ES256), "sig"
		public.Keys = append(public.Keys, key.Public())
		if i == 0 {
			if s.key, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, new(jose.SignerOptions).WithType("JWT")); err != nil {
				return s, err
			}
		}
	}
	for path, doc := range map[string]any{
		"/.well-known/openid-configuration": map[string]any{
			"issuer": s.issuer, "jwks_uri": s.issuer + "/jwks", "response_types_supported": []string{"id_token"},
			"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []jose.SignatureAlgorithm{jose.ES256},
		},
		"/jwks": public,
	} {
		body, err := json.Marshal(doc)
		if err != nil {
			return s, err
		}
		routes.HandleFunc("GET /"+t.ID+path, func(w http.ResponseWriter, r *http.Request) {
			// Kubernetes rejects a new key until max-age has passed.
			w.Header().Del("Cache-Control")
			w.Header().Set("Content-Type", "application/json")
			w.Write(body)
		})
	}
	return s, nil
}

func (s signer) issue(m machine, id uuid.UUID, target, role string, ttl time.Duration) (credential, error) {
	now := time.Now().Truncate(time.Second)
	token, err := jwt.Signed(s.key).Claims(map[string]any{
		"iss": s.issuer, "aud": target, "sub": role + "/" + m.Sub, "groups": []string{role}, "jti": id,
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(ttl).Unix(),
	}).Serialize()
	return credential{token, now.Add(ttl)}, err
}
