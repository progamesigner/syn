package main

import (
	"crypto/subtle"
	"net/http"

	"github.com/google/uuid"
)

func (b *broker) legacy(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+b.clientKey)) != 1 {
		http.Error(w, "unauthorized", 401)
		return
	}
	var req struct{ Role, Code string }
	if !decode(w, r, &req) {
		http.Error(w, "invalid request", 400)
		return
	}
	if req.Role != "user" {
		http.Error(w, "shared key only permits user", 403)
		return
	}
	b.issue(r.Context(), w, uuid.New(), "user")
}
