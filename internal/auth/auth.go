// Package auth authenticates bearer tokens.
package auth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"

	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

// ErrUnauthenticated means that a request has no acceptable token.
var ErrUnauthenticated = errors.New("unauthenticated")

// algorithms are the accepted signature algorithms. The list is fixed: a token
// header must never choose, and symmetric algorithms are left out because every
// verifier could then also sign.
var algorithms = []string{oidc.RS256, oidc.ES256, oidc.EdDSA}

// Identity is an authenticated caller.
type Identity struct {
	PrincipalID string   // Set for people and automation.
	DisplayName string   //
	Type        string   // USER or SERVICE.
	TenantID    string   //
	ClientID    string   // The portal or tool that acts for the principal.
	Groups      []string // Identity provider groups.
	Subject     string   // Token subject. Identifies a workload.
	WorkerZone  string   // Set for workloads only.
	scopes      []string
}

// Key identifies the caller for rate limits.
func (i *Identity) Key() string { return i.TenantID + "/" + i.WorkerZone + "/" + i.Subject }

// HasScopes reports whether the token carries every scope.
func (i *Identity) HasScopes(want []string) bool {
	for _, s := range want {
		if !slices.Contains(i.scopes, s) {
			return false
		}
	}
	return true
}

// Authenticator turns a bearer token into an identity.
type Authenticator interface {
	Authenticate(ctx context.Context, token string) (*Identity, error)
}

type claims struct {
	Subject    string   `json:"sub"`
	TenantID   string   `json:"tenant_id"`
	ClientID   string   `json:"client_id"`
	Groups     []string `json:"groups"`
	Scope      string   `json:"scope"`
	WorkerZone string   `json:"worker_zone"`
}

// NewVerifier discovers an issuer and returns a verifier for its tokens. It checks
// signature, issuer, audience and expiry.
func NewVerifier(ctx context.Context, issuer, audience string) (*oidc.IDTokenVerifier, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("an issuer and an audience are required")
	}
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("discover issuer: %w", err)
	}
	return provider.VerifierContext(ctx, VerifierConfig(audience)), nil
}

// VerifierConfig returns the checks applied to every token.
func VerifierConfig(audience string) *oidc.Config {
	return &oidc.Config{ClientID: audience, SupportedSigningAlgs: algorithms}
}

func parse(ctx context.Context, v *oidc.IDTokenVerifier, token string) (*oidc.IDToken, *claims, error) {
	t, err := v.Verify(ctx, token)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	var c claims
	if err := t.Claims(&c); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrUnauthenticated, err)
	}
	if c.Subject == "" {
		return nil, nil, fmt.Errorf("%w: no subject", ErrUnauthenticated)
	}
	return t, &c, nil
}

// Users authenticates people and automation of one tenant.
type Users struct {
	Verifier *oidc.IDTokenVerifier
	DB       *postgres.DB
}

// Authenticate implements Authenticator. The principal must be active and a member
// of the tenant that the token names. A token without a tenant is an installation
// token. Those are refused until operator authority has a defined source.
func (u *Users) Authenticate(ctx context.Context, token string) (*Identity, error) {
	t, c, err := parse(ctx, u.Verifier, token)
	if err != nil {
		return nil, err
	}
	if c.TenantID == "" {
		return nil, fmt.Errorf("%w: token names no tenant", ErrUnauthenticated)
	}
	id := &Identity{TenantID: c.TenantID, ClientID: c.ClientID, Groups: c.Groups, Subject: c.Subject, scopes: strings.Fields(c.Scope)}
	err = u.DB.InTx(ctx, postgres.Scope{TenantID: c.TenantID}, func(q *query.Queries) error {
		p, err := q.FindPrincipal(ctx, query.FindPrincipalParams{Issuer: t.Issuer, Subject: c.Subject})
		id.PrincipalID, id.Type, id.DisplayName = p.ID, p.Type, p.DisplayName
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: unknown or inactive principal", ErrUnauthenticated)
	}
	if err != nil {
		return nil, fmt.Errorf("look up principal: %w", err)
	}
	return id, nil
}

// Workloads authenticates workers, the vault and the gateway.
type Workloads struct{ Verifier *oidc.IDTokenVerifier }

// Authenticate implements Authenticator. The token is bound to one worker zone.
func (w *Workloads) Authenticate(ctx context.Context, token string) (*Identity, error) {
	_, c, err := parse(ctx, w.Verifier, token)
	if err != nil {
		return nil, err
	}
	if c.WorkerZone == "" {
		return nil, fmt.Errorf("%w: token names no worker zone", ErrUnauthenticated)
	}
	return &Identity{Subject: c.Subject, WorkerZone: c.WorkerZone, scopes: strings.Fields(c.Scope)}, nil
}

type contextKey struct{}

// WithIdentity returns a context that carries id.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

// From returns the caller. It is nil only on a route without authentication.
func From(ctx context.Context) *Identity {
	id, _ := ctx.Value(contextKey{}).(*Identity)
	return id
}
