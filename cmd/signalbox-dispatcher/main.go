// Command signalbox-dispatcher expires leases, publishes events and purges old
// records.
package main

import (
	"context"

	"golang.org/x/sync/errgroup"

	"github.com/coolguy1771/signalbox-sdk/diag"

	"github.com/coolguy1771/signalbox-core/internal/config"
	"github.com/coolguy1771/signalbox-core/internal/dispatch"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
)

func main() {
	config.Main("signalbox-dispatcher", func(c *config.Dispatcher) *config.Process { return &c.Process }, run)
}

func run(ctx context.Context, cfg *config.Dispatcher) error {
	db, err := postgres.Open(ctx, cfg.URL, postgres.RoleSystem)
	if err != nil {
		return err
	}
	defer db.Close()
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return diag.Run(ctx, cfg.Diag, db.Ping) })
	g.Go(func() error { return dispatch.Run(ctx, db) })
	return g.Wait()
}
