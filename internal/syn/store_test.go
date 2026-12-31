package syn

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/amacneil/dbmate/v2/pkg/dbmate"
	_ "github.com/amacneil/dbmate/v2/pkg/driver/postgres"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func testDatabase(t *testing.T) string {
	raw := os.Getenv("SYN_TEST_POSTGRES_URL")
	if raw == "" {
		t.Fatal("set SYN_TEST_POSTGRES_URL for PostgreSQL tests")
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	schema := "syn_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err = conn.Exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	q := u.Query()
	q.Set("search_path", schema)
	q.Set("application_name", schema)
	u.RawQuery = q.Encode()
	migrations := dbmate.New(u)
	migrations.MigrationsDir, migrations.AutoDumpSchema, migrations.Log = []string{"../../migrations"}, false, io.Discard
	if err = migrations.Migrate(); err != nil {
		t.Fatal(err)
	}
	return u.String()
}

func testPool(t *testing.T, dsn string) *sql.DB {
	db, err := openStore(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestMachineLimits(t *testing.T) {
	dsn := testDatabase(t)
	a, b := testPool(t, dsn), testPool(t, dsn)
	m := machine{"tenant", "ins_a", "desk"}
	ctx := t.Context()
	results := make(chan error, 2)
	for _, db := range []*sql.DB{a, b} {
		go func() {
			_, _, err := create(ctx, db, m, request{ID: uuid.New(), Item: "operator", Code: "ABC-234"})
			results <- err
		}()
	}
	first, second := <-results, <-results
	if first == nil {
		first, second = second, first
	}
	if !errors.Is(first, errLimited) || second != nil {
		t.Fatalf("concurrent requests: %v, %v", first, second)
	}
	r := request{ID: uuid.New(), Item: "operator", Code: "DEF-567"}
	for _, step := range []struct {
		sql  string
		want error
	}{
		{"UPDATE request SET status='denied',decided_at=now(),decided_by=1", errLimited},
		{"UPDATE request SET created_at=now()-interval '11 seconds'", nil},
		{"UPDATE request SET created_at=now()-interval '11 seconds'", errLimited},
		{"UPDATE request SET created_at=now()-interval '3 minutes',expires_at=now()-interval '1 minute' WHERE status='pending'", nil},
	} {
		if _, err := a.ExecContext(ctx, step.sql); err != nil {
			t.Fatal(err)
		}
		r.ID = uuid.New()
		if _, _, err := create(ctx, b, m, r); !errors.Is(err, step.want) {
			t.Fatalf("%s: %v", step.sql, err)
		}
	}
}

func TestSilentDatabaseFails(t *testing.T) {
	db := testPool(t, testDatabase(t))
	var idle string
	if err := db.QueryRow("SHOW idle_in_transaction_session_timeout").Scan(&idle); err != nil || idle != "5s" {
		t.Fatalf("idle timeout %q: %v", idle, err)
	}
	start := time.Now()
	if _, err := db.Exec("SELECT pg_sleep(15)"); err == nil || time.Since(start) > silence+3*time.Second {
		t.Fatal("waited past the limit", time.Since(start), err)
	}
}
