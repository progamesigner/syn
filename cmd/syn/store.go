package main

import (
	"context"
	"embed"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

func openStore(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, errors.New("invalid SYN_DATABASE_URL")
	}
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(current_schema()::regnamespace::oid::bigint);
            CREATE TABLE IF NOT EXISTS schema_version(version integer PRIMARY KEY)`); err != nil {
			return err
		}
		var version int
		if err := tx.QueryRow(ctx, "SELECT COALESCE(max(version),0) FROM schema_version").Scan(&version); err != nil {
			return err
		}
		files, err := migrations.ReadDir("migrations")
		if err != nil {
			return err
		}
		if version > len(files) {
			return fmt.Errorf("unsupported database version %d", version)
		}
		for i, file := range files[version:] {
			data, err := migrations.ReadFile("migrations/" + file.Name())
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, string(data)); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, "INSERT INTO schema_version VALUES ($1)", version+i+1); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

type machine struct{ Tenant, Sub, Name string }
type request struct {
	ID   uuid.UUID `json:"id"`
	Item string    `json:"item"`
	Code string    `json:"code"`
}

var errConflict = errors.New("request content changed")
var errLimited = errors.New("operator request pending or cooling down")

func create(ctx context.Context, db *pgxpool.Pool, m machine, r request) (state string, fresh bool, err error) {
	err = pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if r.Item == "operator" {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(current_schema()::regnamespace::oid::int,hashtext($1))`, m.Sub); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE request SET status='expired' WHERE tenant=$1 AND machine_id=$2
            AND status='pending' AND expires_at<=statement_timestamp()`, m.Tenant, m.Sub); err != nil {
				return err
			}
		}
		err := tx.QueryRow(ctx, `INSERT INTO request(id,tenant,machine_id,machine_name,item,code,status,expires_at,issued_at)
            SELECT $1,$2,$3,$4,$5::text,NULLIF($6,''),CASE WHEN $5='user' THEN 'issued' ELSE 'pending' END,
            CASE WHEN $5='operator' THEN statement_timestamp()+interval '2 minutes' END,
            CASE WHEN $5='user' THEN statement_timestamp() END
            WHERE $5='user' OR NOT EXISTS (SELECT FROM request WHERE tenant=$2 AND machine_id=$3 AND item='operator'
            AND created_at>statement_timestamp()-interval '10 seconds')
            ON CONFLICT DO NOTHING RETURNING status`, r.ID, m.Tenant, m.Sub, m.Name, r.Item, r.Code).Scan(&state)
		if err == nil {
			fresh = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var tenant, sub, item, code string
		err = tx.QueryRow(ctx, `SELECT tenant,machine_id,item,COALESCE(code,''),status FROM request WHERE id=$1`, r.ID).Scan(&tenant, &sub, &item, &code, &state)
		if errors.Is(err, pgx.ErrNoRows) {
			return errLimited
		}
		if err != nil {
			return err
		}
		if tenant != m.Tenant || sub != m.Sub {
			return pgx.ErrNoRows
		}
		if item != r.Item || code != r.Code {
			return errConflict
		}
		return nil
	})
	return
}

func claim(ctx context.Context, db *pgxpool.Pool, m machine, id uuid.UUID) (string, error) {
	var state string
	err := db.QueryRow(ctx, `UPDATE request SET status='issued',issued_at=statement_timestamp()
            WHERE id=$1 AND tenant=$2 AND machine_id=$3 AND status='approved'
            AND decided_at+interval '1 minute'>statement_timestamp() RETURNING item`, id, m.Tenant, m.Sub).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		err = db.QueryRow(ctx, `SELECT CASE WHEN (status='pending' AND expires_at<=statement_timestamp())
            OR (status='approved' AND decided_at+interval '1 minute'<=statement_timestamp()) THEN 'expired' ELSE status END
            FROM request WHERE id=$1 AND tenant=$2 AND machine_id=$3`, id, m.Tenant, m.Sub).Scan(&state)
	}
	return state, err
}
