package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"slices"
	"time"
)

const (
	cardLifetime  = 120 * time.Second
	cardCooldown  = 10 * time.Second
	cancelTimeout = 5 * time.Second
)

var errDenied = errors.New("approval denied")
var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func newID() string {
	var b [16]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

var confirmationCode = regexp.MustCompile("^[A-Z2-7]{3}-[A-Z2-7]{3}$")

// newCode returns 30 random bits as two groups that are easy to compare by eye.
func newCode() string {
	s := rand.Text()
	return s[:3] + "-" + s[3:6]
}

type huginn struct {
	api
	account, channel, chat, namespace, cluster string
	lifetime                                   time.Duration // zero means cardLifetime
	cooldown                                   time.Duration // zero means cardCooldown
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

// authorize also returns when the next card may be created.
func (h huginn) authorize(parent context.Context, id, code string) (held time.Time, err error) {
	lifetime := cmp.Or(h.lifetime, cardLifetime)
	ctx, cancel := context.WithTimeout(parent, lifetime)
	defer cancel()
	prompt := fmt.Sprintf("Code %s. Approve only if your terminal shows this code. Grant Sleipnir operator access to Kubernetes %s in namespace %s for 30 minutes? Request %s", code, h.cluster, h.namespace, id)
	body := map[string]any{
		"kind": "options", "prompt": prompt, "free_text": false, "expires_in_s": int(cardLifetime / time.Second),
		"account": h.account, "channel": h.channel, "chat": h.chat,
		"choices": []map[string]string{{"label": "Approve", "value": "approve"}, {"label": "Deny", "value": "deny"}},
	}
	var result interaction
	if ctx.Err() != nil {
		return time.Time{}, errDenied
	}
	// A disconnect must not abort the create call, or the card's ID is lost.
	deadline, _ := ctx.Deadline()
	createCtx, cancelCreate := context.WithDeadline(context.WithoutCancel(parent), deadline)
	defer cancelCreate()
	err = h.call(createCtx, http.MethodPost, "/v1/interactions", id, body, &result)
	created := time.Now()
	var status statusError
	if errors.As(err, &status) && status >= 400 && status < 500 && status != 408 && status != 409 {
		return time.Time{}, err
	}
	expiry, quiet := created.Add(lifetime), created.Add(cmp.Or(h.cooldown, cardCooldown))
	// A card exists or may exist, so however this ends the next one waits for the cooldown.
	defer func() {
		if held.Before(quiet) {
			held = quiet
		}
	}()
	if err != nil {
		return expiry, err
	}
	initial := result
	if !uuid.MatchString(initial.ID) {
		return expiry, errDenied
	}
	defer func() {
		closed := result.ID == initial.ID && slices.Contains([]string{"resolved", "consumed", "expired", "cancelled"}, result.Status)
		if !closed && !h.cancelCard(initial.ID) {
			log.Printf("request=%s approval_cancel=failed", id)
			held = expiry
		}
	}()
	if !uuid.MatchString(initial.AccountID) {
		return time.Time{}, errDenied
	}
	for {
		if result.ID != initial.ID || result.AccountID != initial.AccountID || result.Prompt != prompt ||
			result.Kind != "options" || (result.Delivery != "sent" && result.Delivery != "pending") || !result.Expires.After(time.Now()) ||
			!result.Expires.Equal(initial.Expires) || ctx.Err() != nil {
			return time.Time{}, errDenied
		}
		switch result.Status {
		case "resolved":
			r := result.Response
			if result.Delivery != "sent" || result.ResolvedBy != initial.AccountID || r.Via != "button" || r.Index == nil || *r.Index != 0 || r.Value != "approve" {
				return time.Time{}, errDenied
			}
			return time.Time{}, nil
		case "pending":
			result = interaction{}
			if err := h.call(ctx, http.MethodGet, "/v1/interactions/"+initial.ID+"?wait=25", "", nil, &result); err != nil {
				return time.Time{}, err
			}
			if result.Status == "pending" {
				select {
				case <-ctx.Done():
					return time.Time{}, errDenied
				case <-time.After(250 * time.Millisecond):
				}
			}
		default:
			return time.Time{}, errDenied
		}
	}
}

func (h huginn) cancelCard(id string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), cancelTimeout)
	defer cancel()
	var receipt json.RawMessage
	return h.call(ctx, http.MethodPut, "/v1/interactions/"+id+"/cancellation", "", nil, &receipt) == nil
}
