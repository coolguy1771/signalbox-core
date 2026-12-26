// Package config reads process settings from environment variables that start with
// SIGNALBOX_.
package config

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/caarlos0/env/v11"

	"github.com/coolguy1771/signalbox-sdk/diag"
	"github.com/coolguy1771/signalbox-sdk/telemetry"
)

// Version is set at build time with -ldflags.
var Version = "0.0.0-dev"

// Database locates the database. The variable is cleared after it is read, so it
// does not appear in a child process or a crash dump of the environment.
type Database struct {
	URL string `env:"DATABASE_URL,required,unset"`
}

// Process holds what every long-running command needs.
type Process struct {
	Telemetry telemetry.Config
	Diag      diag.Config
}

// Migrate configures signalbox-migrate.
type Migrate struct {
	Database
	Process
}

// Dispatcher configures signalbox-dispatcher.
type Dispatcher struct {
	Database
	Process
}

// API configures signalbox-api. An API is served only if its address is set, so
// that each audience can run as its own deployment with its own database login.
type API struct {
	Process
	TLSCertFile string `env:"TLS_CERT_FILE"`
	TLSKeyFile  string `env:"TLS_KEY_FILE"`

	// Consumer and administration APIs.
	ConsumerAddr      string `env:"CONSUMER_ADDR"`
	ConsumerURL       string `env:"CONSUMER_URL"`
	AdminAddr         string `env:"ADMIN_ADDR"`
	APIDatabaseURL    string `env:"API_DATABASE_URL,unset"`
	UserIssuer        string `env:"USER_ISSUER"`
	ConsumerAudience  string `env:"CONSUMER_AUDIENCE" envDefault:"signalbox-consumer"`
	AdminAudience     string `env:"ADMIN_AUDIENCE" envDefault:"signalbox-admin"`
	CursorKey         string `env:"CURSOR_KEY,unset"` // 32 bytes or more, in base64.
	WorkerAddr        string `env:"WORKER_ADDR"`
	WorkerURL         string `env:"WORKER_URL"`
	SystemDatabaseURL string `env:"SYSTEM_DATABASE_URL,unset"`
	WorkloadIssuer    string `env:"WORKLOAD_ISSUER"`
	WorkerAudience    string `env:"WORKER_AUDIENCE" envDefault:"signalbox-worker"`
	DecisionKeyFile   string `env:"DECISION_KEY_FILE"`
}

// Validate checks settings that depend on each other.
func (c *API) Validate() error {
	var errs []error
	require := func(ok bool, message string) {
		if !ok {
			errs = append(errs, errors.New(message))
		}
	}
	users := c.ConsumerAddr != "" || c.AdminAddr != ""
	require(users || c.WorkerAddr != "", "set at least one of SIGNALBOX_CONSUMER_ADDR, SIGNALBOX_ADMIN_ADDR and SIGNALBOX_WORKER_ADDR")
	require((c.TLSCertFile == "") == (c.TLSKeyFile == ""), "set both or neither of SIGNALBOX_TLS_CERT_FILE and SIGNALBOX_TLS_KEY_FILE")
	if users {
		require(c.APIDatabaseURL != "", "SIGNALBOX_API_DATABASE_URL is required")
		require(c.UserIssuer != "", "SIGNALBOX_USER_ISSUER is required")
	}
	if c.ConsumerAddr != "" {
		require(isOrigin(c.ConsumerURL), "SIGNALBOX_CONSUMER_URL must be an origin such as https://platform-api.example.com")
		key, err := base64.StdEncoding.DecodeString(c.CursorKey)
		require(err == nil && len(key) >= 32, "SIGNALBOX_CURSOR_KEY must be at least 32 bytes in base64")
	}
	if c.WorkerAddr != "" {
		require(c.SystemDatabaseURL != "", "SIGNALBOX_SYSTEM_DATABASE_URL is required")
		require(c.WorkloadIssuer != "", "SIGNALBOX_WORKLOAD_ISSUER is required")
		require(c.DecisionKeyFile != "", "SIGNALBOX_DECISION_KEY_FILE is required")
		require(isOrigin(c.WorkerURL), "SIGNALBOX_WORKER_URL must be an origin such as https://platform-workers.example.internal")
	}
	return errors.Join(errs...)
}

func isOrigin(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.Path == "" && u.RawQuery == "" && u.User == nil
}

// Load reads T from the environment.
func Load[T any]() (T, error) {
	return env.ParseAsWithOptions[T](env.Options{Prefix: "SIGNALBOX_"})
}

// Main loads the configuration, starts telemetry, and calls run until the process
// is told to stop.
func Main[T any](service string, process func(*T) *Process, run func(context.Context, *T) error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := start(ctx, service, process, run)
	stop()
	if err != nil {
		slog.Error("stopped", "service", service, "error", err)
		os.Exit(1)
	}
}

func start[T any](ctx context.Context, service string, process func(*T) *Process, run func(context.Context, *T) error) (err error) {
	cfg, err := Load[T]()
	if err != nil {
		return fmt.Errorf("configuration: %w", err)
	}
	shutdown, err := telemetry.Setup(ctx, process(&cfg).Telemetry, service, Version)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		err = errors.Join(err, shutdown(ctx))
	}()
	return run(ctx, &cfg)
}
