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

type credential struct {
	Token      string    `json:"token"`
	Expiration time.Time `json:"expirationTimestamp"`
}

type backend interface {
	issue(context.Context, string, time.Duration) (credential, error)
}

type broker struct {
	clientKey string
	approval  huginn
	issuer    backend
}

func (b broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != "POST" || r.URL.Path != "/v1/credentials" {
		http.NotFound(w, r)
		return
	}
	if b.clientKey == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+b.clientKey)) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	var req struct{ Role string }
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || (req.Role != "operator" && req.Role != "user") {
		http.Error(w, "expected user or operator", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 140*time.Second)
	defer cancel()
	id := newID()
	ttl := time.Hour
	if req.Role == "operator" {
		ttl = 30 * time.Minute
		err := b.approval.authorize(ctx, id)
		if err != nil {
			log.Printf("request=%s role=operator result=denied", id)
			if errors.Is(err, errDenied) {
				http.Error(w, "operator access denied", 403)
			} else {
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
