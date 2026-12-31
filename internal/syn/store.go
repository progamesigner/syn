package syn

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"os"
	"time"

	. "github.com/go-jet/jet/v2/postgres"
	"github.com/go-jet/jet/v2/qrm"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/progamesigner/syn/internal/db/syn/public/model"
	"github.com/progamesigner/syn/internal/db/syn/public/table"
	"github.com/progamesigner/syn/internal/sealed"
)

// The connection's search_path picks the schema, not the one Jet generated from.
func init() { table.UseSchema("") }

const silence = 10 * time.Second

// silentConn fails when PostgreSQL stays silent; a long reply keeps it alive.
type silentConn struct{ net.Conn }

func (c silentConn) Read(b []byte) (int, error) {
	_ = c.SetReadDeadline(time.Now().Add(silence))
	n, err := c.Conn.Read(b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		_ = c.Close() // pgx may read again, which would start another wait
	}
	return n, err
}

func (c silentConn) Write(b []byte) (int, error) {
	_ = c.SetWriteDeadline(time.Now().Add(silence))
	return c.Conn.Write(b)
}

func openStore(dsn string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid database_url")
	}
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{Timeout: silence}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return silentConn{c}, nil
	}
	// A replica that vanishes inside a transaction must not keep its locks; poolers refuse this in the DSN.
	db := stdlib.OpenDB(*cfg, stdlib.OptionAfterConnect(func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET idle_in_transaction_session_timeout='5s'")
		return err
	}))
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(10)
	return db, nil
}

type machine struct{ Tenant, Sub, Name string }
type request struct {
	ID      uuid.UUID `json:"id"`
	Item    string    `json:"item"`
	Code    string    `json:"code"`
	Name    string    `json:"name,omitempty"`
	Program string    `json:"program,omitempty"`
	Target  string    `json:"target,omitempty"`
	account bool      // the target is the one that v0.4.0 issues for
	unlock
}

// unlock is what Syn needs to open a sealed file's key. Syn never stores it.
type unlock struct {
	Header    string `json:"header,omitempty"`
	Key       string `json:"key,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
}

var errConflict = errors.New("request content changed")
var errUnregistered = errors.New("this file was not sealed through Syn")
var errLimited = errors.New("request pending or cooling down")

// NOW() would be the start of the transaction, before any wait for the machine's lock.
var now = RawTimestampz("statement_timestamp()")

func inTx(ctx context.Context, db *sql.DB, work func(*sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = work(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func optional(s string) Expression {
	if s == "" {
		return NULL
	}
	return String(s)
}

func create(ctx context.Context, db *sql.DB, m machine, r request) (state string, fresh bool, err error) {
	t := table.Request
	err = inTx(ctx, db, func(tx *sql.Tx) error {
		// Only requests that need a card have a deadline.
		var expires, decided, issued Expression = NULL, NULL, NULL
		free := Bool(true)
		if r.Item == "user" {
			state, issued = "issued", now
		} else {
			lock := RawStatement("SELECT pg_advisory_xact_lock(current_schema()::regnamespace::oid::int, hashtext(#machine))", RawArgs{"#machine": m.Sub})
			if _, err := lock.ExecContext(ctx, tx); err != nil {
				return err
			}
			_, err := t.UPDATE().SET(t.Status.SET(String("expired"))).
				WHERE(t.Tenant.EQ(String(m.Tenant)).AND(t.MachineID.EQ(String(m.Sub))).AND(t.Status.EQ(String("pending"))).AND(t.ExpiresAt.LT_EQ(now))).
				ExecContext(ctx, tx)
			if err != nil {
				return err
			}
			allowed := false
			if r.Item == "unlock" {
				if allowed, err = hasAllowance(ctx, tx, m, r.Name); err != nil {
					return err
				}
			}
			if allowed {
				state, decided = "approved", now
			} else {
				state, expires = "pending", now.ADD(INTERVALd(cardLifetime))
				free = NOT(EXISTS(SELECT(t.ID).FROM(t).WHERE(t.Tenant.EQ(String(m.Tenant)).AND(t.MachineID.EQ(String(m.Sub))).
					AND(t.ExpiresAt.IS_NOT_NULL()).AND(t.CreatedAt.GT(now.SUB(INTERVAL(10, SECOND)))))))
			}
		}
		result, err := t.INSERT(t.ID, t.Tenant, t.MachineID, t.MachineName, t.Item, t.Code, t.Name, t.Program, t.Target, t.Status, t.ExpiresAt, t.DecidedAt, t.IssuedAt).
			QUERY(SELECT(UUID(r.ID), String(m.Tenant), String(m.Sub), String(m.Name), String(r.Item), optional(r.Code), optional(r.Name), optional(r.Program), optional(r.Target),
				String(state), expires, decided, issued).WHERE(free)).
			ON_CONFLICT().DO_NOTHING().ExecContext(ctx, tx)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 1 {
			fresh = err == nil
			return err
		}
		var old model.Request
		err = SELECT(t.AllColumns).FROM(t).WHERE(t.ID.EQ(UUID(r.ID))).QueryContext(ctx, tx, &old)
		if errors.Is(err, qrm.ErrNoRows) {
			return errLimited
		}
		if err != nil {
			return err
		}
		if old.Tenant != m.Tenant || old.MachineID != m.Sub {
			return qrm.ErrNoRows
		}
		if old.Target == nil && r.account {
			old.Target = &r.Target
		}
		if value(old.Target) != r.Target || old.Item != r.Item || value(old.Code) != r.Code || value(old.Name) != r.Name || value(old.Program) != r.Program {
			return errConflict
		}
		state = old.Status
		return nil
	})
	return
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func stored(ctx context.Context, db *sql.DB, m machine, id uuid.UUID) (item, target, state string, err error) {
	t := table.Request
	var r model.Request
	err = SELECT(t.ID, t.Item, t.Target, current()).FROM(t).WHERE(t.ID.EQ(UUID(id)).AND(t.Tenant.EQ(String(m.Tenant))).AND(t.MachineID.EQ(String(m.Sub))).AND(t.Item.IN(String("user"), String("operator")))).
		QueryContext(ctx, db, &r)
	return r.Item, value(r.Target), r.Status, err
}

// claim spends an approved request for one of the items. An empty name matches any.
func claim(ctx context.Context, db *sql.DB, m machine, id uuid.UUID, name string, items ...Expression) (string, error) {
	t := table.Request
	var r model.Request
	mine := t.ID.EQ(UUID(id)).AND(t.Tenant.EQ(String(m.Tenant))).AND(t.MachineID.EQ(String(m.Sub))).AND(t.Item.IN(items...))
	if name != "" {
		mine = mine.AND(t.Name.EQ(String(name)))
	}
	err := inTx(ctx, db, func(tx *sql.Tx) error {
		err := t.UPDATE().SET(t.Status.SET(String("issued")), t.IssuedAt.SET(now)).
			WHERE(mine.AND(t.Status.EQ(String("approved"))).AND(t.DecidedAt.ADD(INTERVAL(1, MINUTE)).GT(now))).
			RETURNING(t.Item, t.Name).QueryContext(ctx, tx, &r)
		if err != nil || r.Item != "allow" {
			return err
		}
		a := table.Allowance
		_, err = a.INSERT(a.RequestID, a.Tenant, a.MachineID, a.Name).VALUES(id, m.Tenant, m.Sub, *r.Name).
			ON_CONFLICT().DO_NOTHING().ExecContext(ctx, tx)
		return err
	})
	if !errors.Is(err, qrm.ErrNoRows) {
		return r.Item, err
	}
	err = SELECT(current()).
		FROM(t).WHERE(mine).QueryContext(ctx, db, &r)
	return r.Status, err
}

func current() Projection {
	return CASE().WHEN(overdue()).THEN(String("expired")).ELSE(table.Request.Status).AS("request.status")
}

func overdue() BoolExpression {
	t := table.Request
	return t.Status.EQ(String("pending")).AND(t.ExpiresAt.LT_EQ(now)).
		OR(t.Status.EQ(String("approved")).AND(t.DecidedAt.ADD(INTERVAL(1, MINUTE)).LT_EQ(now)))
}

func registerFile(ctx context.Context, db *sql.DB, m machine, name string, digest [32]byte) error {
	f := table.SealedFile
	_, err := f.INSERT(f.Tenant, f.Digest, f.Name, f.MachineID).VALUES(m.Tenant, digest[:], name, m.Sub).
		ON_CONFLICT().DO_NOTHING().ExecContext(ctx, db)
	return err
}

func checkRegistered(ctx context.Context, db *sql.DB, m machine, u unlock) error {
	f := table.SealedFile
	digest := sealed.Digest(u.Header, u.Key)
	var found model.SealedFile
	err := SELECT(f.Digest).FROM(f).WHERE(f.Tenant.EQ(String(m.Tenant)).AND(f.Digest.EQ(Bytea(digest[:])))).QueryContext(ctx, db, &found)
	if errors.Is(err, qrm.ErrNoRows) {
		return errUnregistered
	}
	return err
}

func activeAllowance(m machine, name string) BoolExpression {
	a := table.Allowance
	return a.Tenant.EQ(String(m.Tenant)).AND(a.MachineID.EQ(String(m.Sub))).AND(a.Name.EQ(String(name))).AND(a.RevokedAt.IS_NULL())
}

func hasAllowance(ctx context.Context, tx *sql.Tx, m machine, name string) (bool, error) {
	a := table.Allowance
	var found model.Allowance
	err := SELECT(a.RequestID).FROM(a).WHERE(activeAllowance(m, name)).QueryContext(ctx, tx, &found)
	if errors.Is(err, qrm.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func revokeAllowance(ctx context.Context, db *sql.DB, m machine, name string) error {
	a := table.Allowance
	result, err := a.UPDATE().SET(a.RevokedAt.SET(now)).WHERE(activeAllowance(m, name)).ExecContext(ctx, db)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 1 {
		return err
	}
	return qrm.ErrNoRows
}
