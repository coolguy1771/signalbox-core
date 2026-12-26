// Command signalbox-migrate applies database migrations and creates upcoming audit
// partitions. Run it as the schema owner.
package main

import (
	"context"

	"github.com/coolguy1771/signalbox-core/internal/config"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
)

func main() {
	config.Main("signalbox-migrate", func(c *config.Migrate) *config.Process { return &c.Process },
		func(ctx context.Context, c *config.Migrate) error { return postgres.Migrate(ctx, c.URL) })
}
