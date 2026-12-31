package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type credential struct {
	Token      string    `json:"token"`
	Expiration time.Time `json:"expirationTimestamp"`
}

type broker struct {
	clientKey          string
	issuer             kubernetes
	db                 *pgxpool.Pool
	auth               lofn
	channel            telegram
	cluster, namespace string
}

func decode(w http.ResponseWriter, r *http.Request, out any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	return dec.Decode(out) == nil && dec.Decode(new(any)) == io.EOF
}

func (b *broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	if r.URL.Path == "/v1/credentials" && b.clientKey != "" {
		b.legacy(w, r.WithContext(ctx))
		return
	}
	const path = "/v1/requests"
	var id uuid.UUID
	if r.URL.Path != path {
		raw, ok := strings.CutPrefix(r.URL.Path, path+"/")
		raw, end := strings.CutSuffix(raw, "/credential")
		var err error
		id, err = uuid.Parse(raw)
		if !ok || !end || err != nil {
			http.NotFound(w, r)
			return
		}
	}
	m, status := b.auth.authenticate(ctx, r.Header.Get("Authorization"))
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	if r.URL.Path == path {
		var req request
		if !decode(w, r, &req) || req.ID == uuid.Nil || !(req.Item == "user" && req.Code == "" || req.Item == "operator" && confirmationCode.MatchString(req.Code)) {
			http.Error(w, "invalid request", 400)
			return
		}
		state, fresh, err := create(ctx, b.db, m, req)
		if err != nil {
			requestError(w, err)
			return
		}
		if fresh && req.Item == "user" {
			b.issue(ctx, w, req.ID, "user")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": state})
		return
	}
	state, err := claim(ctx, b.db, m, id)
	if err != nil {
		requestError(w, err)
		return
	}
	switch state {
	case "operator":
		b.issue(ctx, w, id, "operator")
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

func requestError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		http.Error(w, "not found", 404)
	case errors.Is(err, errLimited):
		http.Error(w, err.Error(), 429)
	case errors.Is(err, errConflict):
		http.Error(w, err.Error(), 409)
	default:
		log.Printf("database request failed: %v", err)
		http.Error(w, "database unavailable", 503)
	}
}

func (b *broker) issue(ctx context.Context, w http.ResponseWriter, id uuid.UUID, item string) {
	ttl := time.Hour
	if item == "operator" {
		ttl = 30 * time.Minute
	}
	c, err := b.issuer.issue(ctx, item, ttl)
	if err != nil || !valid(c, ttl) {
		log.Printf("request=%s role=%s result=issuance_failed", id, item)
		http.Error(w, "credential unavailable", 502)
		return
	}
	log.Printf("request=%s role=%s expires=%s", id, item, c.Expiration.UTC().Format(time.RFC3339))
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(c)
}

func valid(c credential, ttl time.Duration) bool {
	now := time.Now()
	return c.Token != "" && c.Expiration.After(now) && !c.Expiration.After(now.Add(ttl+5*time.Second))
}
