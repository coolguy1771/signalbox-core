// Package consumerapi implements the API for portals, CLIs and automation.
package consumerapi

import (
	"context"
	"net/http"

	"github.com/coolguy1771/signalbox/api/consumer"

	"github.com/coolguy1771/signalbox-core/internal/auth"
	"github.com/coolguy1771/signalbox-core/internal/authz"
	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

// API implements the consumer contract. Operations that it does not define answer
// 501 through the embedded type.
type API struct {
	consumer.Unimplemented
	db      *postgres.DB
	cursors *cursors
	baseURL string
}

// New returns the API's handler. cursorKey signs page cursors, and baseURL is the
// public address used in links.
func New(db *postgres.DB, authenticator auth.Authenticator, cursorKey []byte, baseURL string) (http.Handler, error) {
	spec, err := consumer.GetSpec()
	if err != nil {
		return nil, err
	}
	api := &API{db: db, cursors: &cursors{key: cursorKey}, baseURL: baseURL}
	ops := httpapi.Operations(spec)
	strict := consumer.NewStrictHandlerWithOptions(api, []consumer.StrictMiddlewareFunc{
		func(next consumer.StrictHandlerFunc, operationID string) consumer.StrictHandlerFunc {
			return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
				httpapi.NameSpan(ctx, operationID)
				if err := authz.RequireAnywhere(ctx, db, subject(ctx), ops[operationID].Permission); err != nil {
					return nil, err
				}
				return next(ctx, w, r, request)
			}
		},
	}, consumer.StrictHTTPServerOptions{RequestErrorHandlerFunc: httpapi.BadRequest, ResponseErrorHandlerFunc: httpapi.HandleError(consumer.ErrNotImplemented)})
	return httpapi.Wrap(httpapi.Options{Name: "consumer", Spec: spec, Authenticator: authenticator, RatePerSecond: 20, Burst: 60},
		consumer.HandlerWithOptions(strict, consumer.StdHTTPServerOptions{ErrorHandlerFunc: httpapi.BadRequest})), nil
}

func subject(ctx context.Context) authz.Subject {
	id := auth.From(ctx)
	return authz.Subject{TenantID: id.TenantID, PrincipalID: id.PrincipalID, Groups: id.Groups}
}

// inTx runs fn as the caller.
func (a *API) inTx(ctx context.Context, fn func(*query.Queries, authz.Subject) error) error {
	s := subject(ctx)
	return a.db.InTx(ctx, postgres.Scope{TenantID: s.TenantID, PrincipalID: s.PrincipalID}, func(q *query.Queries) error { return fn(q, s) })
}

// GetCurrentPrincipal returns the caller.
func (a *API) GetCurrentPrincipal(ctx context.Context, _ consumer.GetCurrentPrincipalRequestObject) (consumer.GetCurrentPrincipalResponseObject, error) {
	id := auth.From(ctx)
	p := consumer.Principal{Id: id.PrincipalID, Object: consumer.PrincipalObjectPRINCIPAL, DisplayName: id.DisplayName, TenantId: id.TenantID, Type: id.Type}
	err := a.inTx(ctx, func(q *query.Queries, s authz.Subject) (err error) {
		if p.Permissions, err = authz.Permissions(ctx, q, s); err != nil {
			return err
		}
		p.TeamIds, err = authz.Teams(ctx, q, s)
		return err
	})
	if err != nil {
		return nil, err
	}
	return consumer.GetCurrentPrincipal200JSONResponse{Body: p}, nil
}
