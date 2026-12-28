package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	telegramURL = "https://api.telegram.org"
	pollWait    = 25 * time.Second
	pollRetry   = time.Second
	pollLimit   = 10 // updates per poll, so that long messages fit in replyLimit
	replyLimit  = 4 << 20
)

var telegramToken = regexp.MustCompile("^[0-9]+:[A-Za-z0-9_-]+$")

// telegram sends a card to one chat and accepts button presses from one user.
type telegram struct {
	url, token string
	chat, user int64
	client     *http.Client
}

type telegramMessage struct {
	ID   int64 `json:"message_id"`
	Chat struct{ ID int64 }
}

type telegramUpdate struct {
	ID    int64 `json:"update_id"`
	Press *struct {
		ID      string
		From    struct{ ID int64 }
		Message *telegramMessage
		Data    string
	} `json:"callback_query"`
}

// rateLimit is an HTTP 429 with the number of seconds to wait.
type rateLimit int

func (rateLimit) Error() string { return statusError(429).Error() }

// connectionError drops any text sent in a response, because it could repeat the token in the URL.
func connectionError(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	// Certificate names and error details can contain arbitrary text.
	var c *tls.CertificateVerificationError
	if errors.As(err, &c) {
		var unknown x509.UnknownAuthorityError
		var hostname x509.HostnameError
		var invalid x509.CertificateInvalidError
		switch {
		case errors.As(c.Err, &unknown):
			return errors.New("TLS certificate signed by unknown authority")
		case errors.As(c.Err, &hostname):
			return errors.New("TLS certificate hostname mismatch")
		case errors.As(c.Err, &invalid) && invalid.Reason == x509.Expired:
			return errors.New("TLS certificate has expired or is not yet valid")
		default:
			return errors.New("TLS certificate verification failed")
		}
	}
	var n net.Error
	if errors.As(err, &n) {
		return n
	}
	return errors.New("Telegram request failed")
}

// call never returns an error that contains the URL, because the URL contains the token.
func (t telegram) call(ctx context.Context, method string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url+"/bot"+t.token+"/"+method, bytes.NewReader(b))
	if err != nil {
		return errors.New("invalid Telegram request")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		return connectionError(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 {
		var refusal struct {
			Parameters struct {
				RetryAfter int `json:"retry_after"`
			}
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, replyLimit)).Decode(&refusal)
		return rateLimit(refusal.Parameters.RetryAfter)
	}
	if resp.StatusCode != 200 {
		return statusError(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, replyLimit))
	if err != nil {
		return connectionError(err)
	}
	var envelope struct {
		OK     bool
		Result json.RawMessage
	}
	if json.Unmarshal(data, &envelope) != nil || !envelope.OK || json.Unmarshal(envelope.Result, out) != nil {
		return errors.New("invalid Telegram response")
	}
	return nil
}

func (t telegram) notify(ctx context.Context, c card) (int64, error) {
	var sent telegramMessage
	err := t.call(ctx, "sendMessage", map[string]any{
		"chat_id": t.chat, "text": c.prompt,
		"reply_markup": map[string]any{"inline_keyboard": [][]map[string]string{{
			{"text": "Approve", "callback_data": "approve:" + c.id},
			{"text": "Deny", "callback_data": "deny:" + c.id},
		}}},
	}, &sent)
	if err != nil {
		return 0, err
	}
	if sent.ID == 0 || sent.Chat.ID != t.chat {
		return 0, errors.New("unexpected Telegram message")
	}
	return sent.ID, nil
}

// close replaces the text, which also removes the buttons.
func (t telegram) close(ctx context.Context, c card, message int64, outcome string) error {
	var edited json.RawMessage
	return t.call(ctx, "editMessageText", map[string]any{
		"chat_id": t.chat, "message_id": message, "text": c.prompt + "\n\n" + outcome,
	}, &edited)
}

func (t telegram) verify(ctx context.Context, c card, message int64) (bool, error) {
	// Update IDs restart at random after an idle week, so the offset lasts for one card only.
	var offset int64
	var failed error // the last completed poll's failure
	for {
		began := time.Now()
		updates, err := t.poll(ctx, offset)
		if ctx.Err() != nil {
			// A poll that was still waiting for a press had recovered.
			if time.Since(began) > pollRetry {
				failed = nil
			}
			return false, failed
		}
		failed = err
		if err != nil {
			var status statusError
			if errors.As(err, &status) && status >= 400 && status < 500 && status != 409 {
				return false, err
			}
			wait := pollRetry
			var limited rateLimit
			if errors.As(err, &limited) {
				wait = max(wait, time.Duration(limited)*time.Second)
			}
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
			continue
		}
		for _, u := range updates {
			offset = u.ID + 1
			p := u.Press
			if p == nil || p.Message == nil || p.From.ID != t.user || p.Message.Chat.ID != t.chat || p.Message.ID != message {
				continue
			}
			action, id, _ := strings.Cut(p.Data, ":")
			if id != c.id || (action != "approve" && action != "deny") {
				continue
			}
			// The answer already counts, so it must not wait for this.
			go t.acknowledge(context.WithoutCancel(ctx), p.ID)
			return action == "approve", nil
		}
	}
}

func (t telegram) poll(ctx context.Context, offset int64) (updates []telegramUpdate, err error) {
	ctx, cancel := context.WithTimeout(ctx, pollWait+5*time.Second)
	defer cancel()
	err = t.call(ctx, "getUpdates", map[string]any{
		"offset": offset, "limit": pollLimit, "timeout": int(pollWait / time.Second), "allowed_updates": []string{"callback_query"},
	}, &updates)
	return updates, err
}

// acknowledge only stops the button's progress bar, so its failure changes nothing.
func (t telegram) acknowledge(ctx context.Context, query string) {
	ctx, cancel := context.WithTimeout(ctx, closeTimeout)
	defer cancel()
	var done bool
	_ = t.call(ctx, "answerCallbackQuery", map[string]any{"callback_query_id": query}, &done)
}
