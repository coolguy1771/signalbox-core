// Command signalbox-api serves the consumer, administration and worker APIs, each
// on its own listener.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"golang.org/x/sync/errgroup"

	"github.com/coolguy1771/signalbox-sdk/diag"

	"github.com/coolguy1771/signalbox-core/internal/adminapi"
	"github.com/coolguy1771/signalbox-core/internal/auth"
	"github.com/coolguy1771/signalbox-core/internal/config"
	"github.com/coolguy1771/signalbox-core/internal/consumerapi"
	"github.com/coolguy1771/signalbox-core/internal/decision"
	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/workerapi"
)

func main() {
	config.Main("signalbox-api", func(c *config.API) *config.Process { return &c.Process }, run)
}

type listener struct {
	addr    string
	handler http.Handler
}

func run(ctx context.Context, cfg *config.API) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	var listeners []listener
	var checks []diag.Check

	if cfg.ConsumerAddr != "" || cfg.AdminAddr != "" {
		db, err := postgres.Open(ctx, cfg.APIDatabaseURL, postgres.RoleAPI)
		if err != nil {
			return err
		}
		defer db.Close()
		checks = append(checks, db.Ping)
		more, err := userAPIs(ctx, cfg, db)
		if err != nil {
			return err
		}
		listeners = append(listeners, more...)
	}
	if cfg.WorkerAddr != "" {
		db, err := postgres.Open(ctx, cfg.SystemDatabaseURL, postgres.RoleSystem)
		if err != nil {
			return err
		}
		defer db.Close()
		checks = append(checks, db.Ping)
		h, err := workerAPI(ctx, cfg, db)
		if err != nil {
			return err
		}
		listeners = append(listeners, listener{cfg.WorkerAddr, h})
	}

	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		return diag.Run(ctx, cfg.Diag, func(ctx context.Context) error {
			var errs []error
			for _, check := range checks {
				errs = append(errs, check(ctx))
			}
			return errors.Join(errs...)
		})
	})
	for _, l := range listeners {
		g.Go(func() error {
			return httpapi.Serve(ctx, httpapi.ServerConfig{Addr: l.addr, CertFile: cfg.TLSCertFile, KeyFile: cfg.TLSKeyFile}, l.handler)
		})
	}
	return g.Wait()
}

func userAPIs(ctx context.Context, cfg *config.API, db *postgres.DB) ([]listener, error) {
	var listeners []listener
	if cfg.ConsumerAddr != "" {
		verifier, err := auth.NewVerifier(ctx, cfg.UserIssuer, cfg.ConsumerAudience)
		if err != nil {
			return nil, err
		}
		key, err := base64.StdEncoding.DecodeString(cfg.CursorKey)
		if err != nil {
			return nil, errors.New("cursor key is not base64")
		}
		h, err := consumerapi.New(db, &auth.Users{Verifier: verifier, DB: db}, key, cfg.ConsumerURL)
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, listener{cfg.ConsumerAddr, h})
	}
	if cfg.AdminAddr != "" {
		verifier, err := auth.NewVerifier(ctx, cfg.UserIssuer, cfg.AdminAudience)
		if err != nil {
			return nil, err
		}
		h, err := adminapi.New(db, &auth.Users{Verifier: verifier, DB: db})
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, listener{cfg.AdminAddr, h})
	}
	return listeners, nil
}

func workerAPI(ctx context.Context, cfg *config.API, db *postgres.DB) (http.Handler, error) {
	verifier, err := auth.NewVerifier(ctx, cfg.WorkloadIssuer, cfg.WorkerAudience)
	if err != nil {
		return nil, err
	}
	signer, err := decision.LoadSigner(cfg.DecisionKeyFile)
	if err != nil {
		return nil, err
	}
	return workerapi.New(db, &auth.Workloads{Verifier: verifier}, signer, cfg.WorkerURL)
}
