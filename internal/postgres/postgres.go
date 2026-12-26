// Package postgres opens the core database and scopes every transaction to one
// database role, tenant and principal.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

// Database roles created by the schema. The login role must be a member of the
// role that a process uses, and of no other.
const (
	RoleAPI    = "platform_api"
	RoleSystem = "platform_system"
)

// Scope sets who a transaction acts for. Row-level security reads these values;
// with an empty tenant, no tenant row is visible to RoleAPI.
type Scope struct{ TenantID, PrincipalID string }

// DB is a pool whose transactions all run as one database role.
type DB struct {
	pool *pgxpool.Pool
	role string
}

// Open connects to the database. It verifies that the login may use the role.
func Open(ctx context.Context, url, role string) (*DB, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		// The error can repeat the connection string, so it is not wrapped.
		return nil, errors.New("database URL is not valid")
	}
	cfg.ConnConfig.Tracer = otelpgx.NewTracer(otelpgx.WithDisableConnectionDetailsInAttributes())
	cfg.ConnConfig.RuntimeParams["application_name"] = "signalbox-" + role
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "15000"
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = "30000"
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.MaxConnLifetime = time.Hour
	cfg.MaxConnLifetimeJitter = 5 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db := &DB{pool: pool, role: role}
	if err := otelpgx.RecordStats(pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("record pool metrics: %w", err)
	}
	if err := db.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("use database role %s: %w", role, err)
	}
	return db, nil
}

// Close closes the pool.
func (db *DB) Close() { db.pool.Close() }

// Ping checks the connection and the role.
func (db *DB) Ping(ctx context.Context) error {
	return db.InTx(ctx, Scope{}, func(*query.Queries) error { return nil })
}

// InTx runs fn in a transaction. The settings are local to the transaction, so
// they cannot leak to the next user of a pooled connection.
func (db *DB) InTx(ctx context.Context, s Scope, fn func(*query.Queries) error) error {
	return pgx.BeginFunc(ctx, db.pool, func(tx pgx.Tx) error {
		q := query.New(tx)
		if err := q.ScopeTransaction(ctx, query.ScopeTransactionParams{Role: db.role, TenantID: s.TenantID, PrincipalID: s.PrincipalID}); err != nil {
			return fmt.Errorf("scope transaction: %w", err)
		}
		return fn(q)
	})
}

// Raised returns the message of an error that a database function raised, such as
// STALE_GENERATION, or an empty string.
func Raised(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Message
	}
	return ""
}
