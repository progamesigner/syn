package syn

import (
	"context"
	"crypto/hpke"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	. "github.com/go-jet/jet/v2/postgres"
	"github.com/go-jet/jet/v2/qrm"
	"github.com/google/uuid"

	"github.com/progamesigner/syn/internal/config"
	"github.com/progamesigner/syn/internal/sealed"
)

type credential struct {
	Token      string    `json:"token"`
	Expiration time.Time `json:"expirationTimestamp"`
}

type broker struct {
	kubernetes api
	signers    map[string]signer
	db         *sql.DB
	auth       lofn
	channel    telegram
	targets    []config.Target
	kid        string
	key        hpke.PrivateKey
	routes     *http.ServeMux
}

func decode(w http.ResponseWriter, r *http.Request, out any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	return dec.Decode(out) == nil && dec.Decode(new(any)) == io.EOF
}

func (b *broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	b.routes.ServeHTTP(w, r)
}

func (b *broker) authenticated(next func(context.Context, http.ResponseWriter, *http.Request, machine)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		m, status := b.auth.authenticate(ctx, r.Header.Get("Authorization"))
		if status != 0 {
			http.Error(w, http.StatusText(status), status)
			return
		}
		next(ctx, w, r, m)
	}
}

func (b *broker) request(ctx context.Context, w http.ResponseWriter, r *http.Request, m machine) {
	var req request
	if !decode(w, r, &req) || !b.accept(m, &req) {
		http.Error(w, "invalid request", 400)
		return
	}
	if req.Item == "unlock" {
		if err := checkRegistered(ctx, b.db, m, req.unlock); err != nil {
			requestError(w, err)
			return
		}
	}
	state, fresh, err := create(ctx, b.db, m, req)
	if err != nil {
		requestError(w, err)
		return
	}
	if fresh && req.Item == "user" {
		target, _ := b.find(m.Tenant, req.Target)
		b.issue(ctx, w, m, req.ID, target, "user")
		return
	}
	reply(w, map[string]string{"status": state})
}

// accept checks a request. For unlock, the name comes from the sealed header, not from the machine.
func (b *broker) accept(m machine, r *request) bool {
	if r.ID == uuid.Nil || (r.Item == "user") != (r.Code == "") || r.Item != "user" && !confirmationCode.MatchString(r.Code) {
		return false
	}
	switch r.Item {
	case "user", "operator":
		t, ok := b.find(m.Tenant, r.Target)
		r.Target, r.account = t.Name, t.Credential == "service_account"
		return ok && r.Name == "" && r.Program == "" && r.unlock == unlock{} && slices.Contains(t.Roles, r.Item)
	case "allow":
		return r.Target == "" && sealed.ValidName(r.Name) && r.Program == "" && r.unlock == unlock{}
	case "unlock":
		h, _, err := b.open(m, r.unlock)
		_, keyErr := sealed.ParsePublicKey(r.PublicKey)
		if err != nil || keyErr != nil || r.Target != "" || r.Name != "" || r.Program == "" || len(r.Program) > 255 || strings.ContainsFunc(r.Program, func(c rune) bool { return !unicode.IsPrint(c) }) {
			return false
		}
		r.Name = h.Name
		return true
	}
	return false
}

// find returns a tenant's target. v0.4.0 names none and only knows the service accounts.
func (b *broker) find(tenant, name string) (config.Target, bool) {
	i := slices.IndexFunc(b.targets, func(t config.Target) bool {
		return t.Tenant == tenant && (t.Name == name || name == "" && t.Credential == "service_account")
	})
	if i < 0 {
		return config.Target{}, false
	}
	return b.targets[i], true
}

func (b *broker) open(m machine, u unlock) (sealed.Header, []byte, error) {
	h, err := sealed.ParseHeader(u.Header)
	if err != nil {
		return h, nil, err
	}
	if h.KID != b.kid || h.Tenant != m.Tenant {
		return h, nil, errors.New("sealed for another key or tenant")
	}
	key, err := sealed.UnwrapKey(b.key, sealed.HeaderInfo(u.Header), u.Key)
	return h, key, err
}

// register records a file that syn seal made, so that Syn opens no other.
func (b *broker) register(ctx context.Context, w http.ResponseWriter, r *http.Request, m machine) {
	var u unlock
	if !decode(w, r, &u) {
		http.Error(w, "invalid request", 400)
		return
	}
	h, _, err := b.open(m, u)
	if err != nil || u.PublicKey != "" {
		http.Error(w, "invalid request", 400)
		return
	}
	if err = registerFile(ctx, b.db, m, h.Name, sealed.Digest(u.Header, u.Key)); err != nil {
		requestError(w, err)
		return
	}
	slog.Info("sealed file registered", "machine", m.Sub, "name", h.Name)
	reply(w, map[string]string{"status": "registered"})
}

func (b *broker) collect(ctx context.Context, w http.ResponseWriter, r *http.Request, m machine) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var state, name, wrapped string
	var target config.Target
	switch r.PathValue("result") {
	case "credential":
		var item, name string
		if item, name, state, err = stored(ctx, b.db, m, id); err != nil {
			requestError(w, err)
			return
		}
		var ok bool
		// Another replica may still offer it.
		if target, ok = b.find(m.Tenant, name); !ok || !slices.Contains(target.Roles, item) {
			http.Error(w, "target or role not configured", 503)
			return
		}
		if state != "pending" {
			state, err = claim(ctx, b.db, m, id, "", String("user"), String("operator"))
		}
	case "allowance":
		state, err = claim(ctx, b.db, m, id, "", String("allow"))
	case "key":
		var u unlock
		if !decode(w, r, &u) {
			http.Error(w, "invalid request", 400)
			return
		}
		h, key, openErr := b.open(m, u)
		to, keyErr := sealed.ParsePublicKey(u.PublicKey)
		if openErr = errors.Join(openErr, keyErr); openErr == nil {
			wrapped, openErr = sealed.WrapKey(to, sealed.RequestInfo(id.String()), key)
		}
		if openErr != nil {
			http.Error(w, "invalid request", 400)
			return
		}
		if err = checkRegistered(ctx, b.db, m, u); err != nil {
			requestError(w, err)
			return
		}
		name = h.Name
		state, err = claim(ctx, b.db, m, id, name, String("unlock"))
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		requestError(w, err)
		return
	}
	switch state {
	case "operator":
		b.issue(ctx, w, m, id, target, "operator")
	case "unlock":
		slog.Info("sealed file unlocked", "request", id, "machine", m.Sub, "name", name)
		reply(w, map[string]string{"key": wrapped})
	case "allow":
		slog.Info("allowance created", "request", id, "machine", m.Sub)
		reply(w, map[string]string{"status": "allowed"})
	case "pending", "approved":
		w.WriteHeader(202)
	case "denied":
		http.Error(w, "denied", 403)
	case "expired":
		http.Error(w, "expired", 410)
	case "issued":
		http.Error(w, "already issued", 409)
	}
}

func (b *broker) disallow(ctx context.Context, w http.ResponseWriter, r *http.Request, m machine) {
	name := r.PathValue("name")
	if err := revokeAllowance(ctx, b.db, m, name); err != nil {
		requestError(w, err)
		return
	}
	slog.Info("allowance revoked", "machine", m.Sub, "name", name)
	reply(w, map[string]string{"status": "revoked"})
}

func reply(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(body)
}

func requestError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, qrm.ErrNoRows):
		http.Error(w, "not found", 404)
	case errors.Is(err, errUnregistered):
		http.Error(w, err.Error(), 422)
	case errors.Is(err, errLimited):
		http.Error(w, err.Error(), 429)
	case errors.Is(err, errConflict):
		http.Error(w, err.Error(), 409)
	default:
		slog.Error("database request failed", "error", err)
		http.Error(w, "database unavailable", 503)
	}
}

func (b *broker) issue(ctx context.Context, w http.ResponseWriter, m machine, id uuid.UUID, target config.Target, item string) {
	ttl := time.Hour
	if item == "operator" {
		ttl = 30 * time.Minute
	}
	var c credential
	var err error
	if target.Credential == "signed" {
		c, err = b.signers[m.Tenant].issue(m, id, target.Name, item, ttl)
	} else {
		c, err = kubernetes{b.kubernetes, target.AccountNamespace}.issue(ctx, item, ttl)
	}
	if err == nil && (!valid(c) || time.Until(c.Expiration) > ttl+5*time.Second) {
		err = fmt.Errorf("empty token or unexpected expiration %s", c.Expiration.UTC())
	}
	if err != nil {
		slog.Error("credential issuance failed", "request", id, "role", item, "error", err)
		http.Error(w, "credential unavailable", 502)
		return
	}
	slog.Info("credential issued", "request", id, "role", item, "expires", c.Expiration.UTC())
	reply(w, c)
}

func valid(c credential) bool { return c.Token != "" && c.Expiration.After(time.Now()) }
