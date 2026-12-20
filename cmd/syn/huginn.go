package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"
)

var errDenied = errors.New("approval denied")
var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type huginn struct {
	api
	account, channel, chat, namespace, cluster string
}

type interaction struct {
	ID, Status, Kind, Prompt string
	AccountID                string    `json:"account_id"`
	ResolvedBy               string    `json:"resolved_by_account_id"`
	Delivery                 string    `json:"delivery_status"`
	Expires                  time.Time `json:"expires_at"`
	Response                 struct {
		Via, Value string
		Index      *int
	}
}

func (h huginn) authorize(parent context.Context, id string) error {
	ctx, cancel := context.WithTimeout(parent, 120*time.Second)
	defer cancel()
	prompt := fmt.Sprintf("Grant Sleipnir operator access to Kubernetes %s in namespace %s for 30 minutes? Request %s", h.cluster, h.namespace, id)
	body := map[string]any{
		"kind": "options", "prompt": prompt, "free_text": false, "expires_in_s": 120,
		"account": h.account, "channel": h.channel, "chat": h.chat,
		"choices": []map[string]string{{"label": "Approve", "value": "approve"}, {"label": "Deny", "value": "deny"}},
	}
	var result interaction
	if err := h.call(ctx, http.MethodPost, "/v1/interactions", id, body, &result); err != nil {
		return err
	}
	initial := result
	if !uuid.MatchString(initial.ID) || !uuid.MatchString(initial.AccountID) {
		return errDenied
	}
	for {
		if result.ID != initial.ID || result.AccountID != initial.AccountID || result.Prompt != prompt ||
			result.Kind != "options" || (result.Delivery != "sent" && result.Delivery != "pending") || !result.Expires.After(time.Now()) ||
			!result.Expires.Equal(initial.Expires) || ctx.Err() != nil {
			return errDenied
		}
		switch result.Status {
		case "resolved":
			r := result.Response
			if result.Delivery != "sent" || result.ResolvedBy != initial.AccountID || r.Via != "button" || r.Index == nil || *r.Index != 0 || r.Value != "approve" {
				return errDenied
			}
			return nil
		case "pending":
			result = interaction{}
			if err := h.call(ctx, http.MethodGet, "/v1/interactions/"+initial.ID+"?wait=25", "", nil, &result); err != nil {
				return err
			}
			if result.Status == "pending" {
				select {
				case <-ctx.Done():
					return errDenied
				case <-time.After(250 * time.Millisecond):
				}
			}
		default:
			return errDenied
		}
	}
}
