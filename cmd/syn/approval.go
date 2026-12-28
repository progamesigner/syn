package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sync"
	"time"
)

const (
	cardLifetime = 120 * time.Second
	cardCooldown = 10 * time.Second
	sendTimeout  = 10 * time.Second
	closeTimeout = 5 * time.Second
)

var errDenied = errors.New("approval denied")
var errBusy = errors.New("another approval is pending or cooling down")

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

// card is one approval request. Its ID is random and never reused.
type card struct{ id, prompt string }

type notifier interface {
	notify(context.Context, card) (message int64, err error)
	close(ctx context.Context, c card, message int64, outcome string) error
}

// verifier waits for the answer to a card until the context ends.
type verifier interface {
	verify(ctx context.Context, c card, message int64) (approved bool, err error)
}

// approvals owns the card lifecycle, so a card is worthless once authorize returns.
type approvals struct {
	notifier           notifier
	verifier           verifier
	cluster, namespace string

	mu   sync.Mutex
	busy bool
	next time.Time // no new card before this
}

func (a *approvals) acquire() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.busy || time.Now().Before(a.next) {
		return false
	}
	a.busy = true
	return true
}

func (a *approvals) release(next time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.busy, a.next = false, next
}

func (a *approvals) authorize(parent context.Context, id, code string, ttl time.Duration) error {
	if !a.acquire() {
		return errBusy
	}
	var next time.Time
	defer func() { a.release(next) }()
	if parent.Err() != nil {
		return errDenied
	}
	ctx, cancel := context.WithTimeout(parent, cardLifetime)
	defer cancel()
	c := card{id, fmt.Sprintf("Code %s. Approve only if your terminal shows this code. Grant Sleipnir operator access to Kubernetes %s in namespace %s for %d minutes? Request %s",
		code, a.cluster, a.namespace, int(ttl.Minutes()), id)}
	// A disconnect must not abort the send, or the message ID is lost.
	sendCtx, cancelSend := context.WithTimeout(context.WithoutCancel(parent), sendTimeout)
	defer cancelSend()
	message, err := a.notifier.notify(sendCtx, c)
	next = time.Now().Add(cardCooldown)
	if err != nil {
		return err
	}
	approved, err := a.verifier.verify(ctx, c, message)
	outcome := "Denied"
	switch {
	case parent.Err() != nil:
		outcome, err = "Cancelled", errDenied
	case err != nil:
		outcome = "Unavailable"
	case ctx.Err() != nil:
		outcome, err = "Expired", errDenied
	case approved:
		outcome = "Approved"
	default:
		err = errDenied
	}
	closeCtx, cancelClose := context.WithTimeout(context.WithoutCancel(parent), closeTimeout)
	defer cancelClose()
	if closeErr := a.notifier.close(closeCtx, c, message, outcome); closeErr != nil {
		log.Printf("request=%s approval_close=failed error=%q", id, closeErr)
	}
	return err
}
