package syn

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/progamesigner/syn/internal/config"
)

func eventually(t *testing.T, check func() bool) {
	t.Helper()
	// A busy disk can stall PostgreSQL for seconds, so only go test's own timeout ends this.
	for !check() {
		time.Sleep(10 * time.Millisecond)
	}
}

func start(t *testing.T, b *broker) func() {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); b.runTelegram(ctx) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	return stop
}

func operator() request     { return request{ID: uuid.New(), Item: "operator", Code: "ABC-234"} }
func path(r request) string { return "/v1/requests/" + r.ID.String() + "/credential" }

func TestRestartAndClaimOnce(t *testing.T) {
	f := setup(t)
	r := operator()
	expect(t, f.a, "access-a", r, 200)
	expect(t, f.b, "access-a", r, 200)
	changed := r
	changed.Code = "DEF-567"
	expect(t, f.b, "access-a", changed, 409)
	changed.Code = "bad"
	expect(t, f.b, "access-a", changed, 400)
	stop := start(t, f.a)
	eventually(t, func() bool {
		var saved bool
		return f.a.db.QueryRow("SELECT message_id IS NOT NULL FROM request WHERE id=$1", r.ID).Scan(&saved) == nil && saved
	})
	stop()
	c := f.telegram.card(0)
	for _, part := range []string{"desk", "ins_a", "of tenant tenant", "workloads", "dev", r.Code, r.ID.String()} {
		if !strings.Contains(c.text, part) {
			t.Errorf("missing %q", part)
		}
	}
	f.telegram.press(pressed{testUser + 1, testChat, c.message, c.deny})
	f.telegram.press(pressed{testUser, testChat + 1, c.message, c.deny})
	f.telegram.press(pressed{testUser, testChat, c.message, "deny:" + uuid.NewString()})
	f.telegram.approve(0)
	f.telegram.deny(0)
	start(t, f.b)
	eventually(t, func() bool { return len(f.telegram.edited()) == 1 })
	if f.telegram.sent() != 1 || !strings.HasSuffix(f.telegram.edited()[0], "Approved") || f.issued.Load() != 0 {
		t.Fatal("wrong outcome or issued without collection")
	}
	if post(f.b, "access-b", path(r), nil).Code != 404 {
		t.Fatal("another machine collected")
	}
	f.revoked.Store(true)
	if post(f.a, "access-a", path(r), nil).Code != 401 {
		t.Fatal("revoked machine collected")
	}
	f.revoked.Store(false)
	results := make(chan int, 2)
	for _, b := range []*broker{f.a, f.b} {
		go func() { results <- post(b, "access-a", path(r), nil).Code }()
	}
	codes := []int{<-results, <-results}
	slices.Sort(codes)
	if !slices.Equal(codes, []int{200, 409}) || f.issued.Load() != 1 {
		t.Fatalf("claims %v, TokenRequests %d", codes, f.issued.Load())
	}
}

func TestLockLoss(t *testing.T) {
	f := setup(t)
	var polling atomic.Bool
	f.a.channel.client.Transport = memory{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/getUpdates") {
			polling.Store(true)
			defer polling.Store(false)
		}
		f.telegram.ServeHTTP(w, r)
	})}
	a, b := operator(), operator()
	expect(t, f.a, "access-a", a, 200)
	expect(t, f.b, "access-b", b, 200)
	stop := start(t, f.a)
	eventually(t, func() bool {
		var n int
		return polling.Load() && f.b.db.QueryRow("SELECT count(message_id) FROM request").Scan(&n) == nil && n == 2
	})
	start(t, f.b)
	const locks = ` FROM pg_locks WHERE database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND classid=4294967295 AND locktype='advisory' AND objid=(-current_schema()::regnamespace::oid::bigint)::int::oid AND objsubid=1`
	eventually(t, func() bool {
		var idle bool
		err := f.b.db.QueryRow(`SELECT backend_xmin IS NULL FROM pg_stat_activity
 WHERE application_name=current_schema() AND query LIKE 'SELECT pg%advisory_lock(%'
 AND (state='idle' OR wait_event_type='Lock') AND pid NOT IN (SELECT pid` + locks + ` AND granted)`).Scan(&idle)
		if err != nil {
			return false
		}
		if !idle {
			t.Fatal("standby holds a snapshot")
		}
		return true
	})
	if _, err := f.b.db.Exec("SELECT pg_terminate_backend(pid)" + locks + " AND granted"); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return !polling.Load() })
	stop()
	f.telegram.deny(0)
	f.telegram.approve(1)
	eventually(t, func() bool { return len(f.telegram.edited()) == 2 })
	if f.telegram.sent() != 2 || post(f.b, "access-a", path(a), nil).Code != 403 || post(f.b, "access-b", path(b), nil).Code != 200 {
		t.Fatal("takeover failed")
	}
}

func TestVanishedLeaderLosesLock(t *testing.T) {
	f := setup(t)
	ctx := t.Context()
	r := operator()
	expect(t, f.a, "access-a", r, 200)
	vanished, err := f.a.db.Conn(ctx) // it never checks its lock again
	if err != nil {
		t.Fatal(err)
	}
	defer vanished.Close()
	if acquired, err := tryLead(ctx, vanished); err != nil || !acquired {
		t.Fatal(acquired, err)
	}
	start(t, f.b)
	eventually(t, func() bool { return f.telegram.sent() == 1 })
	var press telegramUpdate
	if err := json.Unmarshal(fmt.Appendf(nil, `{"callback_query":{"id":"q","from":{"id":%d},"message":{"chat":{"id":%d}},"data":"approve:%s"}}`, testUser, testChat, r.ID), &press); err != nil {
		t.Fatal(err)
	}
	// Both replicas may handle the same press, but only the first decides.
	var decided [2]time.Time
	for i, b := range []*broker{f.a, f.b} {
		if err := b.answer(ctx, press); err != nil {
			t.Fatal(err)
		}
		if err := f.a.db.QueryRow("SELECT decided_at FROM request WHERE id=$1 AND status='approved'", r.ID).Scan(&decided[i]); err != nil {
			t.Fatal(err)
		}
	}
	if decided[0] != decided[1] {
		t.Fatal("one press decided twice")
	}
	// A quiet leader keeps the lock for longer than the session timeout.
	time.Sleep(10 * time.Second)
	standby, err := f.a.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer standby.Close()
	if acquired, err := tryLead(ctx, standby); err != nil || acquired {
		t.Fatal("a healthy leader lost the lock", err)
	}
}

func TestStandbyReplacesDeadConnection(t *testing.T) {
	var dsn string
	f := setup(t, func(c *config.Server) { dsn = c.DatabaseURL })
	settings, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dial := settings.DialFunc
	var connected atomic.Pointer[lossyConn]
	settings.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &lossyConn{Conn: conn}, nil
	}
	settings.AfterConnect = func(_ context.Context, c *pgconn.PgConn) error {
		connected.Store(c.Conn().(*lossyConn))
		return nil
	}
	f.b.db = stdlib.OpenDB(*settings)
	defer f.b.db.Close()
	stop := start(t, f.a)
	eventually(t, func() bool { return f.a.db.Stats().InUse > 0 })
	start(t, f.b)
	eventually(t, func() bool { return connected.Load() != nil })
	connected.Load().lost.Store(true)
	stop()
	expect(t, f.a, "access-a", operator(), 200)
	eventually(t, func() bool { return f.telegram.sent() == 1 })
}

func TestDeadlinesAndSpentRequest(t *testing.T) {
	for _, scenario := range []string{"pending", "approved", "failed"} {
		t.Run(scenario, func(t *testing.T) {
			f := setup(t)
			ctx := t.Context()
			r := operator()
			expect(t, f.a, "access-a", r, 200)
			if post(f.b, "access-a", path(r), nil).Code != 202 {
				t.Fatal("not pending")
			}
			if err := f.a.refresh(ctx); err != nil {
				t.Fatal(err)
			}
			c := f.telegram.card(0)
			if scenario == "pending" {
				if _, err := f.a.db.Exec("UPDATE request SET created_at=now()-interval '3 minutes',expires_at=now()-interval '1 minute'"); err != nil {
					t.Fatal(err)
				}
			}
			f.telegram.press(pressed{testUser, testChat, c.message + 1, c.approve})
			start(t, f.b)
			eventually(t, func() bool { return len(f.telegram.edited()) == 1 })
			if scenario == "approved" {
				if _, err := f.a.db.Exec("UPDATE request SET created_at=now()-interval '2 minutes',decided_at=now()-interval '61 seconds' WHERE status='approved'"); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "failed" {
				f.fail.Store(true)
				if post(f.a, "access-a", path(r), nil).Code != 502 || post(f.b, "access-a", path(r), nil).Code != 409 || f.issued.Load() != 1 {
					t.Fatal("failed request reused")
				}
			} else if post(f.a, "access-a", path(r), nil).Code != 410 || f.issued.Load() != 0 {
				t.Fatal("expired request issued")
			}
		})
	}
}
