// Package adminapi serves the administration contract. No operation is implemented
// yet: each one is authenticated, authorized and validated, and then answers 501.
package adminapi

import (
	"context"
	"net/http"

	"github.com/coolguy1771/signalbox/api/admin"

	"github.com/coolguy1771/signalbox-core/internal/auth"
	"github.com/coolguy1771/signalbox-core/internal/authz"
	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
)

// API implements the administration contract.
type API struct{ admin.Unimplemented }

// New returns the API's handler.
func New(db *postgres.DB, authenticator auth.Authenticator) (http.Handler, error) {
	spec, err := admin.GetSpec()
	if err != nil {
		return nil, err
	}
	ops := httpapi.Operations(spec)
	strict := admin.NewStrictHandlerWithOptions(&API{}, []admin.StrictMiddlewareFunc{
		func(next admin.StrictHandlerFunc, operationID string) admin.StrictHandlerFunc {
			return func(ctx context.Context, w http.ResponseWriter, r *http.Request, request any) (any, error) {
				httpapi.NameSpan(ctx, operationID)
				op := ops[operationID]
				// Only tenant tokens are accepted so far. They never carry installation
				// authority, and an operation without a permission is a contract error.
				if op.Authority == "INSTALLATION" || op.Permission == "" {
					return nil, httpapi.Forbidden("INSTALLATION_AUTHORITY_REQUIRED")
				}
				id := auth.From(ctx)
				s := authz.Subject{TenantID: id.TenantID, PrincipalID: id.PrincipalID, Groups: id.Groups}
				if err := authz.RequireAnywhere(ctx, db, s, op.Permission); err != nil {
					return nil, err
				}
				return next(ctx, w, r, request)
			}
		},
	}, admin.StrictHTTPServerOptions{RequestErrorHandlerFunc: httpapi.BadRequest, ResponseErrorHandlerFunc: httpapi.HandleError(admin.ErrNotImplemented)})
	return httpapi.Wrap(httpapi.Options{Name: "admin", Spec: spec, Authenticator: authenticator, RatePerSecond: 10, Burst: 30},
		admin.HandlerWithOptions(strict, admin.StdHTTPServerOptions{ErrorHandlerFunc: httpapi.BadRequest})), nil
}
