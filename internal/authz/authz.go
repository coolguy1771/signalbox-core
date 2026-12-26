// Package authz decides what a principal may do. The default is to deny.
//
// It implements role assignments at tenant, application and component scope. The
// parts that are not implemented yet fail closed: an assignment with conditions
// grants nothing, an environment-scoped assignment grants nothing, and a guardrail
// that names a permission denies it. The rules themselves are SQL functions, so that
// every query shares them: see migration 00003.
package authz

import (
	"context"
	"fmt"
	"slices"

	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

// Revision identifies the evaluation rules in stored decisions.
const Revision = "rbac-1"

// Subject is who a decision is about.
type Subject struct {
	TenantID    string
	PrincipalID string
	Groups      []string // Identity provider groups.
}

// Grants says where a subject holds one permission.
type Grants struct {
	Tenant       bool
	Applications []string
	Components   []string
}

// Any reports whether the permission is held anywhere.
func (g Grants) Any() bool { return g.Tenant || len(g.Applications) > 0 || len(g.Components) > 0 }

// Covers reports whether the permission is held for a component.
func (g Grants) Covers(applicationID, componentID string) bool {
	return g.Tenant || slices.Contains(g.Applications, applicationID) || slices.Contains(g.Components, componentID)
}

// Lookup returns where the subject holds a permission.
func Lookup(ctx context.Context, q *query.Queries, s Subject, permission string) (Grants, error) {
	g, err := q.LookupPermission(ctx, query.LookupPermissionParams{
		TenantID: s.TenantID, PrincipalID: s.PrincipalID, Groups: groups(s), PermissionID: permission,
	})
	if err != nil {
		return Grants{}, fmt.Errorf("evaluate %s: %w", permission, err)
	}
	return Grants(g), nil
}

// Permissions lists what a subject holds anywhere in the tenant.
func Permissions(ctx context.Context, q *query.Queries, s Subject) ([]string, error) {
	ids, err := q.ListPermissions(ctx, query.ListPermissionsParams{TenantID: s.TenantID, PrincipalID: s.PrincipalID, Groups: groups(s)})
	if err != nil {
		return nil, fmt.Errorf("list permissions: %w", err)
	}
	return ids, nil
}

// Teams lists the teams that a subject belongs to.
func Teams(ctx context.Context, q *query.Queries, s Subject) ([]string, error) {
	ids, err := q.ListTeams(ctx, query.ListTeamsParams{TenantID: s.TenantID, PrincipalID: s.PrincipalID, Groups: groups(s)})
	if err != nil {
		return nil, fmt.Errorf("list teams: %w", err)
	}
	return ids, nil
}

// groups is never nil, because SQL would compare with NULL and match nothing.
func groups(s Subject) []string {
	if s.Groups == nil {
		return []string{}
	}
	return s.Groups
}

// RequireAnywhere refuses a caller who does not hold a permission at any scope. It
// is a first check: a handler must still check the resource itself. An operation
// that declares no permission passes, because every signed-in principal may use it.
func RequireAnywhere(ctx context.Context, db *postgres.DB, s Subject, permission string) error {
	if permission == "" {
		return nil
	}
	return db.InTx(ctx, postgres.Scope{TenantID: s.TenantID, PrincipalID: s.PrincipalID}, func(q *query.Queries) error {
		g, err := Lookup(ctx, q, s, permission)
		if err != nil {
			return err
		}
		if !g.Any() {
			return httpapi.Forbidden("PERMISSION_DENIED")
		}
		return nil
	})
}
