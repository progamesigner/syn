package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"time"
)

const requestTimeout = 140 * time.Second

type credential struct {
	Token      string    `json:"token"`
	Expiration time.Time `json:"expirationTimestamp"`
}

type backend interface {
	issue(context.Context, string, time.Duration) (credential, error)
}

type broker struct {
	clientKey string
	approval  *approvals
	issuer    backend
}

func (b *broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.Path != "/v1/credentials" {
		http.NotFound(w, r)
		return
	}
	if b.clientKey == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+b.clientKey)) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	var req struct{ Role, Code string }
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || (req.Role != "operator" && req.Role != "user") {
		http.Error(w, "expected user or operator", 400)
		return
	}
	if req.Role == "operator" && !confirmationCode.MatchString(req.Code) {
		http.Error(w, "operator requires a confirmation code", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	id := newID()
	ttl := time.Hour
	if req.Role == "operator" {
		ttl = 30 * time.Minute
		if err := b.approval.authorize(ctx, id, req.Code, ttl); err != nil {
			switch {
			case errors.Is(err, errBusy):
				http.Error(w, "operator requests are temporarily refused", 429)
			case errors.Is(err, errDenied):
				log.Printf("request=%s role=operator result=denied", id)
				http.Error(w, "operator access denied", 403)
			default:
				log.Printf("request=%s role=operator result=unavailable error=%q", id, err)
				http.Error(w, "approval unavailable", 502)
			}
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	c, err := b.issuer.issue(ctx, req.Role, ttl)
	if err != nil || !valid(c, ttl) {
		log.Printf("request=%s role=%s result=issuance_failed", id, req.Role)
		http.Error(w, "credential unavailable", 502)
		return
	}
	log.Printf("request=%s role=%s expires=%s", id, req.Role, c.Expiration.UTC().Format(time.RFC3339))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c)
}

func valid(c credential, ttl time.Duration) bool {
	now := time.Now()
	return c.Token != "" && c.Expiration.After(now) && !c.Expiration.After(now.Add(ttl+5*time.Second))
}
