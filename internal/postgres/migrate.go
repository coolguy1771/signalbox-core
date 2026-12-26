package postgres

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

//go:embed migrations/*.sql
var migrations embed.FS

// auditMonths is how many monthly audit partitions exist ahead of time.
const auditMonths = 3

// Migrate applies pending migrations and creates upcoming audit partitions. Run it
// as the schema owner, at each deployment and at least once a month.
func Migrate(ctx context.Context, url string) (err error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		// The error can repeat the connection string, so it is not wrapped.
		return errors.New("database URL is not valid")
	}
	defer pool.Close()
	db := stdlib.OpenDBFromPool(pool) // goose needs database/sql.
	defer func() { err = errors.Join(err, db.Close()) }()

	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, dir)
	if err != nil {
		return fmt.Errorf("load migrations: %w", err)
	}
	results, err := provider.Up(ctx)
	if err != nil {
		return fmt.Errorf("apply migrations: %w", err)
	}
	for _, r := range results {
		slog.InfoContext(ctx, "migration applied", "version", r.Source.Version, "duration", r.Duration.String())
	}
	// Only the owner may create partitions, so the dispatcher cannot do this.
	if err := query.New(pool).AddAuditPartitions(ctx, auditMonths); err != nil {
		return fmt.Errorf("create audit partitions: %w", err)
	}
	return nil
}
