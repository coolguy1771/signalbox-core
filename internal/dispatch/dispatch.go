// Package dispatch runs the periodic work that keeps the ledger moving: it expires
// leases, publishes events and purges old records. Several replicas can run at
// once, because each database function takes its own locks.
package dispatch

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/sync/errgroup"

	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

const scope = "github.com/coolguy1771/signalbox-core/internal/dispatch"

type job struct {
	name  string
	every time.Duration
	run   func(*query.Queries, context.Context) error
}

var jobs = []job{
	{"expire leases", 5 * time.Second, (*query.Queries).ExpireLeases},
	{"publish events", time.Second, (*query.Queries).PublishEvents},
	{"purge", time.Hour, (*query.Queries).Purge},
}

// Run works until ctx ends. A failed job is logged and tried again at its next turn.
func Run(ctx context.Context, db *postgres.DB) error {
	stop, err := observeQueue(db)
	if err != nil {
		return err
	}
	defer stop()
	g, ctx := errgroup.WithContext(ctx)
	for _, j := range jobs {
		g.Go(func() error {
			ticker := time.NewTicker(j.every)
			defer ticker.Stop()
			for {
				if err := Once(ctx, db, j.name, j.run); err != nil && ctx.Err() == nil {
					slog.ErrorContext(ctx, "job failed", "job", j.name, "error", err)
				}
				select {
				case <-ctx.Done():
					return nil
				case <-ticker.C:
				}
			}
		})
	}
	return g.Wait()
}

// Once runs one job in its own transaction and trace.
func Once(ctx context.Context, db *postgres.DB, name string, run func(*query.Queries, context.Context) error) error {
	ctx, span := otel.Tracer(scope).Start(ctx, name)
	defer span.End()
	err := db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error { return run(q, ctx) })
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "job failed")
	}
	return err
}

// observeQueue exports the signals that section 13 of the design asks operators to
// watch: work by state, unknown outcomes and the age of the oldest queued task.
func observeQueue(db *postgres.DB) (stop func(), err error) {
	meter := otel.Meter(scope)
	operations, err := meter.Int64ObservableGauge("signalbox.operations", metric.WithDescription("Operations that have not ended, by state."))
	if err != nil {
		return nil, err
	}
	oldest, err := meter.Float64ObservableGauge("signalbox.queue.oldest_task.age", metric.WithUnit("s"),
		metric.WithDescription("How long the oldest ready task has waited, by instance."))
	if err != nil {
		return nil, err
	}
	registration, err := meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		return db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
			open, err := q.CountOpenOperations(ctx)
			if err != nil {
				return fmt.Errorf("count operations: %w", err)
			}
			for _, c := range open {
				o.ObserveInt64(operations, c.Operations, metric.WithAttributes(attribute.String("state", c.State)))
			}
			ages, err := q.ListQueueAges(ctx)
			if err != nil {
				return fmt.Errorf("measure queue: %w", err)
			}
			for _, a := range ages {
				o.ObserveFloat64(oldest, a.Seconds, metric.WithAttributes(attribute.String("signalbox.instance.id", a.InstanceID)))
			}
			return nil
		})
	}, operations, oldest)
	if err != nil {
		return nil, err
	}
	return func() { _ = registration.Unregister() }, nil
}
