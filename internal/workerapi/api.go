// Package workerapi implements the private protocol between core and one worker
// zone. The database functions in the ledger schema change state; this package
// authenticates workers, rechecks policy and signs decisions.
package workerapi

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coolguy1771/signalbox/api/worker"

	"github.com/coolguy1771/signalbox-core/internal/auth"
	"github.com/coolguy1771/signalbox-core/internal/decision"
	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
)

const (
	keysPath         = "/.well-known/jwks.json"
	leaseSeconds     = 60
	heartbeatSeconds = 15
	sessionLifetime  = 5 * time.Minute
	defaultWait      = 20
	pollInterval     = time.Second
)

// API implements the worker contract.
type API struct {
	worker.Unimplemented
	db      *postgres.DB
	signer  *decision.Signer
	baseURL string
}

// New returns the API's handler. db must use postgres.RoleSystem. baseURL is the
// address that workers use, and it is also the issuer of signed decisions.
func New(db *postgres.DB, authenticator auth.Authenticator, signer *decision.Signer, baseURL string) (http.Handler, error) {
	spec, err := worker.GetSpec()
	if err != nil {
		return nil, err
	}
	keys, err := signer.KeySet()
	if err != nil {
		return nil, err
	}
	strict := worker.NewStrictHandlerWithOptions(&API{db: db, signer: signer, baseURL: baseURL}, []worker.StrictMiddlewareFunc{
		func(next worker.StrictHandlerFunc, operationID string) worker.StrictHandlerFunc {
			return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
				httpapi.NameSpan(ctx, operationID)
				response, err := next(ctx, w, r, request)
				return response, translate(err)
			}
		},
	}, worker.StrictHTTPServerOptions{RequestErrorHandlerFunc: httpapi.BadRequest, ResponseErrorHandlerFunc: httpapi.HandleError(worker.ErrNotImplemented)})

	api := httpapi.Wrap(httpapi.Options{Name: "worker", Spec: spec, Authenticator: authenticator, RatePerSecond: 200, Burst: 400},
		worker.HandlerWithOptions(strict, worker.StdHTTPServerOptions{ErrorHandlerFunc: httpapi.BadRequest}))
	// This is not a ServeMux, because its pattern would replace the span name.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != keysPath {
			api.ServeHTTP(w, r)
			return
		}
		// Public keys only. Workers need them before they can trust anything else.
		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(keys)
	}), nil
}

// raised maps the errors that database functions raise to responses.
var raised = map[string]int{
	"SESSION_EXPIRED":         http.StatusForbidden,
	"STALE_GENERATION":        http.StatusConflict,
	"AUTHORITY_CHANGED":       http.StatusConflict,
	"INSUFFICIENT_LEASE_TIME": http.StatusConflict,
	"SUBMISSION_MISSING":      http.StatusConflict,
	"OUTCOME_NOT_ALLOWED":     http.StatusUnprocessableEntity,
}

func translate(err error) error {
	if status, ok := raised[postgres.Raised(err)]; ok {
		return &httpapi.Problem{Status: status, Code: postgres.Raised(err), Cause: err}
	}
	return err
}

func unprocessable(code string) error {
	return &httpapi.Problem{Status: http.StatusUnprocessableEntity, Code: code}
}

// sameHost reports whether link is an https URL on the host of base. Links from a
// provider are shown to people, so they must not lead anywhere else.
func sameHost(link, base string) bool {
	l, err := url.Parse(link)
	if err != nil {
		return false
	}
	b, err := url.Parse(base)
	return err == nil && l.Scheme == "https" && l.User == nil && strings.EqualFold(l.Host, b.Host)
}
