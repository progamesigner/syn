package syn

import (
	"context"
	"crypto/rand"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	. "github.com/go-jet/jet/v2/postgres"
	"github.com/google/uuid"

	"github.com/progamesigner/syn/internal/db/syn/public/model"
	"github.com/progamesigner/syn/internal/db/syn/public/table"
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
		slog.Error("Telegram session ended", "error", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(pollRetry):
		}
	}
}

func (b *broker) lead(parent context.Context) error {
	conn, err := b.db.Conn(parent)
	if err != nil {
		return err
	}
	// Close alone would return the connection to the pool with the lock still held.
	defer conn.Raw(func(any) error { return driver.ErrBadConn })
	for {
		var acquired bool
		if err = conn.QueryRowContext(parent, "SELECT pg_try_advisory_lock(-current_schema()::regnamespace::oid::bigint)").Scan(&acquired); err != nil {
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
	// Check the lock's connection even while Telegram is holding a long poll.
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		ping, stop := context.WithTimeout(ctx, time.Second)
		err = conn.PingContext(ping)
		stop()
		if err != nil {
			return err
		}
	}
}

func retry(ctx context.Context, err error) {
	delay := pollRetry
	if err != nil && ctx.Err() == nil {
		slog.Error("Telegram", "error", err)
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
	t := table.Request
	_, err = t.UPDATE().SET(t.Status.SET(String(state)), t.DecidedAt.SET(now), t.DecidedBy.SET(Int64(p.From.ID))).
		WHERE(t.ID.EQ(UUID(id)).AND(t.Tenant.EQ(String(b.auth.tenant))).AND(t.Status.EQ(String("pending"))).AND(t.ExpiresAt.GT(now))).
		ExecContext(ctx, b.db)
	if err == nil {
		b.channel.acknowledge(ctx, p.ID)
	}
	return err
}

func (b *broker) cards(ctx context.Context) {
	for ctx.Err() == nil {
		retry(ctx, b.refresh(ctx))
	}
}

func (b *broker) refresh(ctx context.Context) error {
	t := table.Request
	if _, err := t.UPDATE().SET(t.Status.SET(String("expired"))).WHERE(overdue()).ExecContext(ctx, b.db); err != nil {
		return err
	}
	var cards []model.Request
	err := SELECT(t.AllColumns).FROM(t).
		WHERE(t.Tenant.EQ(String(b.auth.tenant)).AND(
			t.Status.EQ(String("pending")).AND(t.MessageID.IS_NULL()).
				OR(t.Status.NOT_EQ(String("pending")).AND(t.MessageID.IS_NOT_NULL()).AND(NOT(t.CardClosed))))).
		ORDER_BY(t.CreatedAt).QueryContext(ctx, b.db, &cards)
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

func (b *broker) prompt(r model.Request) string {
	who := fmt.Sprintf("machine %q (%s)", r.MachineName, r.MachineID)
	var what string
	switch r.Item {
	case "operator":
		what = fmt.Sprintf("Grant %s operator access to Kubernetes %s in namespace %s for 30 minutes?", who, b.target.Name, b.target.Namespace)
	case "unlock":
		what = fmt.Sprintf("Let %s open sealed file %s once for program %q?", who, value(r.Name), value(r.Program))
	case "allow":
		what = fmt.Sprintf("Let %s always open sealed file %s for any program, without asking again?", who, value(r.Name))
	}
	return fmt.Sprintf("Code %s. Approve only if your terminal shows this code. %s Request %s", value(r.Code), what, r.ID)
}

func (b *broker) updateCard(ctx context.Context, r model.Request) error {
	t := table.Request
	c := card{r.ID.String(), b.prompt(r)}
	if r.MessageID == nil {
		send, cancel := context.WithTimeout(ctx, sendTimeout)
		defer cancel()
		message, err := b.channel.notify(send, c)
		if err != nil {
			return err
		}
		_, err = t.UPDATE().SET(t.MessageID.SET(Int64(message))).WHERE(t.ID.EQ(UUID(r.ID)).AND(t.MessageID.IS_NULL())).ExecContext(ctx, b.db)
		return err
	}
	outcome := map[string]string{"issued": "Approved", "approved": "Approved", "denied": "Denied", "expired": "Expired"}[r.Status]
	edit, cancel := context.WithTimeout(ctx, closeTimeout)
	defer cancel()
	if err := b.channel.close(edit, c, *r.MessageID, outcome); err != nil && err != statusError(400) {
		return err
	}
	_, err := t.UPDATE().SET(t.CardClosed.SET(Bool(true))).WHERE(t.ID.EQ(UUID(r.ID)).AND(NOT(t.CardClosed))).ExecContext(ctx, b.db)
	return err
}
