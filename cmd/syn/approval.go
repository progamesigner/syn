package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

const (
	cardLifetime = 2 * time.Minute
	sendTimeout  = 10 * time.Second
	closeTimeout = 5 * time.Second
)

var confirmationCode = regexp.MustCompile("^[A-Z2-7]{3}-[A-Z2-7]{3}$")

func newCode() string {
	s := rand.Text()
	return s[:3] + "-" + s[3:6]
}

type card struct{ id, prompt string }

func (b *broker) runTelegram(ctx context.Context) {
	for ctx.Err() == nil {
		err := b.lead(ctx)
		if ctx.Err() != nil {
			return
		}
		log.Printf("Telegram session ended: %v", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(pollRetry):
		}
	}
}

func (b *broker) lead(parent context.Context) error {
	conn, err := pgx.ConnectConfig(parent, b.db.Config().ConnConfig)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	for {
		var acquired bool
		if err = conn.QueryRow(parent, "SELECT pg_try_advisory_lock(-current_schema()::regnamespace::oid::bigint)").Scan(&acquired); err != nil {
			return err
		}
		if acquired {
			break
		}
		retry(parent, nil)
	}
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	workers.Go(func() { b.pollAnswers(ctx) })
	workers.Go(func() { b.cards(ctx) })
	defer workers.Wait()
	defer cancel()
	// Read the lock socket even while Telegram is holding a long poll.
	for {
		wait, stop := context.WithTimeout(ctx, time.Second)
		_, err = conn.WaitForNotification(wait)
		stop()
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		ping, stop := context.WithTimeout(ctx, time.Second)
		err = conn.Ping(ping)
		stop()
		if err != nil {
			return err
		}
	}
}

func retry(ctx context.Context, err error) {
	delay := pollRetry
	if err != nil && ctx.Err() == nil {
		log.Printf("Telegram: %v", err)
		var limited rateLimit
		if errors.As(err, &limited) {
			delay = max(delay, time.Duration(limited)*time.Second)
		}
	}
	select {
	case <-ctx.Done():
	case <-time.After(delay):
	}
}

func (b *broker) pollAnswers(ctx context.Context) {
	var offset int64
	for ctx.Err() == nil {
		updates, err := b.channel.poll(ctx, offset)
		if err == nil && len(updates) == 0 {
			offset = 0
		}
		for _, u := range updates {
			if err = b.answer(ctx, u); err != nil {
				break
			}
			offset = u.ID + 1
		}
		if err != nil {
			retry(ctx, err)
		}
	}
}

func (b *broker) answer(ctx context.Context, u telegramUpdate) error {
	p := u.Press
	if p == nil || p.Message == nil || p.From.ID != b.channel.user || p.Message.Chat.ID != b.channel.chat {
		return nil
	}
	action, raw, _ := strings.Cut(p.Data, ":")
	id, err := uuid.Parse(raw)
	if err != nil || (action != "approve" && action != "deny") {
		return nil
	}
	state := "denied"
	if action == "approve" {
		state = "approved"
	}
	_, err = b.db.Exec(ctx, `UPDATE request SET status=$1, decided_at=statement_timestamp(), decided_by=$2
   WHERE id=$3 AND tenant=$4 AND status='pending' AND expires_at>statement_timestamp()`, state, p.From.ID, id, b.auth.tenant)
	if err == nil {
		b.channel.acknowledge(ctx, p.ID)
	}
	return err
}

type pendingCard struct {
	ID                          uuid.UUID
	Name, Machine, Code, Status string
	Message                     int64
}

func (b *broker) cards(ctx context.Context) {
	for ctx.Err() == nil {
		retry(ctx, b.refresh(ctx))
	}
}

func (b *broker) refresh(ctx context.Context) error {
	if _, err := b.db.Exec(ctx, `UPDATE request SET status='expired'
   WHERE (status='pending' AND expires_at<=statement_timestamp())
      OR (status='approved' AND decided_at+interval '1 minute'<=statement_timestamp())`); err != nil {
		return err
	}
	rows, err := b.db.Query(ctx, `SELECT id,machine_name,machine_id,code,status,COALESCE(message_id,0)
   FROM request WHERE tenant=$1 AND ((status='pending' AND message_id IS NULL)
      OR (status<>'pending' AND message_id IS NOT NULL AND NOT card_closed))
   ORDER BY created_at`, b.auth.tenant)
	if err != nil {
		return err
	}
	cards, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pendingCard])
	if err != nil {
		return err
	}
	var last error
	for _, r := range cards {
		if err = b.updateCard(ctx, r); err != nil {
			var limited rateLimit
			if ctx.Err() != nil || errors.As(err, &limited) {
				return err
			}
			last = err
		}
	}
	return last
}

func (b *broker) updateCard(ctx context.Context, r pendingCard) error {
	c := card{r.ID.String(), fmt.Sprintf("Code %s. Approve only if your terminal shows this code. Grant machine %q (%s) operator access to Kubernetes %s in namespace %s for 30 minutes? Request %s", r.Code, r.Name, r.Machine, b.cluster, b.namespace, r.ID)}
	if r.Message == 0 {
		send, cancel := context.WithTimeout(ctx, sendTimeout)
		defer cancel()
		message, err := b.channel.notify(send, c)
		if err != nil {
			return err
		}
		_, err = b.db.Exec(ctx, "UPDATE request SET message_id=$1 WHERE id=$2 AND message_id IS NULL", message, r.ID)
		return err
	}
	outcome := map[string]string{"issued": "Approved", "approved": "Approved", "denied": "Denied", "expired": "Expired"}[r.Status]
	edit, cancel := context.WithTimeout(ctx, closeTimeout)
	defer cancel()
	if err := b.channel.close(edit, c, r.Message, outcome); err != nil && err != statusError(400) {
		return err
	}
	_, err := b.db.Exec(ctx, "UPDATE request SET card_closed=true WHERE id=$1 AND NOT card_closed", r.ID)
	return err
}
