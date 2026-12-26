// Package test runs core against a real PostgreSQL server and the real SDK runner.
package test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/coolguy1771/signalbox-core/internal/adminapi"
	"github.com/coolguy1771/signalbox-core/internal/auth"
	"github.com/coolguy1771/signalbox-core/internal/consumerapi"
	"github.com/coolguy1771/signalbox-core/internal/decision"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/workerapi"
)

const (
	image  = "postgres:17-alpine@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325"
	issuer = "https://idp.example"
	digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	sha    = "80a95b41e939fdfe914dc62aa76f58d01c4d6751"
)

var (
	adminURL  string
	databases atomic.Int64
)

// TestMain migrates one template database. Each test then gets its own copy, which
// is fast and lets the tests run in parallel.
func TestMain(m *testing.M) {
	os.Exit(func() int {
		ctx := context.Background()
		c, err := tcpostgres.Run(ctx, image, tcpostgres.WithDatabase("template"), tcpostgres.BasicWaitStrategies(),
			testcontainers.WithCmdArgs("-c", "max_connections=300", "-c", "fsync=off"))
		defer func() { _ = testcontainers.TerminateContainer(c) }()
		if err != nil {
			log.Print(err)
			return 1
		}
		if adminURL, err = c.ConnectionString(ctx, "sslmode=disable"); err != nil {
			log.Print(err)
			return 1
		}
		// Twice, because a migration job must be safe to repeat.
		for range 2 {
			if err := postgres.Migrate(ctx, adminURL); err != nil {
				log.Print(err)
				return 1
			}
		}
		conn, err := pgx.Connect(ctx, adminURL)
		if err != nil {
			log.Print(err)
			return 1
		}
		// The services log in as ordinary users, never as a superuser: a superuser
		// would skip row-level security if a role switch were missing.
		_, err = conn.Exec(ctx, `
			CREATE ROLE api_login LOGIN PASSWORD 'x' NOINHERIT; GRANT platform_api TO api_login;
			CREATE ROLE system_login LOGIN PASSWORD 'x' NOINHERIT; GRANT platform_system TO system_login;`)
		_ = conn.Close(ctx)
		if err != nil {
			log.Print(err)
			return 1
		}
		return m.Run()
	}())
}

type env struct {
	t        *testing.T
	sql      *pgxpool.Pool // Superuser, for fixtures and assertions.
	system   *postgres.DB
	key      *ecdsa.PrivateKey
	consumer *httptest.Server
	admin    *httptest.Server
	worker   *httptest.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := t.Context()
	name := fmt.Sprintf("test_%d", databases.Add(1))
	conn, err := pgx.Connect(ctx, strings.Replace(adminURL, "/template?", "/postgres?", 1))
	require.NoError(t, err)
	_, err = conn.Exec(ctx, "CREATE DATABASE "+name+" TEMPLATE template")
	require.NoError(t, err)
	require.NoError(t, conn.Close(ctx))

	at := func(user string) string {
		u, err := url.Parse(adminURL)
		require.NoError(t, err)
		u.Path = "/" + name
		if user != "" {
			u.User = url.UserPassword(user, "x")
		}
		return u.String()
	}
	e := &env{t: t}
	e.sql, err = pgxpool.New(ctx, at(""))
	require.NoError(t, err)
	t.Cleanup(e.sql.Close)
	api, err := postgres.Open(ctx, at("api_login"), postgres.RoleAPI)
	require.NoError(t, err)
	t.Cleanup(api.Close)
	e.system, err = postgres.Open(ctx, at("system_login"), postgres.RoleSystem)
	require.NoError(t, err)
	t.Cleanup(e.system.Close)

	e.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	verifier := func(audience string) *oidc.IDTokenVerifier {
		return oidc.NewVerifier(issuer, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{e.key.Public()}}, auth.VerifierConfig(audience))
	}
	h, err := consumerapi.New(api, &auth.Users{Verifier: verifier("consumer"), DB: api}, []byte("0123456789abcdef0123456789abcdef"), "https://platform-api.example.com")
	require.NoError(t, err)
	e.consumer = httptest.NewServer(h)
	t.Cleanup(e.consumer.Close)
	h, err = adminapi.New(api, &auth.Users{Verifier: verifier("admin"), DB: api})
	require.NoError(t, err)
	e.admin = httptest.NewServer(h)
	t.Cleanup(e.admin.Close)

	signer, err := decision.NewSigner(e.key)
	require.NoError(t, err)
	e.worker = httptest.NewUnstartedServer(nil)
	h, err = workerapi.New(e.system, &auth.Workloads{Verifier: verifier("worker")}, signer, "http://"+e.worker.Listener.Addr().String())
	require.NoError(t, err)
	e.worker.Config.Handler = h
	e.worker.Start()
	t.Cleanup(e.worker.Close)

	e.exec(fixtures)
	return e
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	_, err := e.sql.Exec(e.t.Context(), sql, args...)
	require.NoError(e.t, err)
}

func (e *env) text(sql string, args ...any) string {
	e.t.Helper()
	var s *string
	require.NoError(e.t, e.sql.QueryRow(e.t.Context(), sql, args...).Scan(&s))
	if s == nil {
		return ""
	}
	return *s
}

type claims map[string]any

func (e *env) token(audience, subject string, extra claims) string {
	e.t.Helper()
	c := claims{"iss": issuer, "aud": audience, "sub": subject, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range extra {
		c[k] = v
	}
	payload, err := json.Marshal(c)
	require.NoError(e.t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: e.key}, nil)
	require.NoError(e.t, err)
	sig, err := signer.Sign(payload)
	require.NoError(e.t, err)
	s, err := sig.CompactSerialize()
	require.NoError(e.t, err)
	return s
}

func (e *env) user(subject, tenant string, groups ...string) string {
	return e.token("consumer", subject, claims{"tenant_id": tenant, "scope": "platform.read platform.write", "groups": groups})
}

func (e *env) workerToken(subject, zone string) string {
	return e.token("worker", subject, claims{"worker_zone": zone, "scope": "worker"})
}

func (e *env) tokenFile(token string) string {
	path := filepath.Join(e.t.TempDir(), "token")
	require.NoError(e.t, os.WriteFile(path, []byte(token), 0o600))
	return path
}

// get sends a GET request and decodes the JSON response.
func (e *env) get(target, token string) (int, http.Header, map[string]any) {
	e.t.Helper()
	req, err := http.NewRequestWithContext(e.t.Context(), http.MethodGet, target, nil)
	require.NoError(e.t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := http.DefaultClient.Do(req)
	require.NoError(e.t, err)
	defer func() { _ = res.Body.Close() }()
	var body map[string]any
	require.NoError(e.t, json.NewDecoder(res.Body).Decode(&body))
	return res.StatusCode, res.Header, body
}

const fixtures = `
INSERT INTO core.tenants (id, display_name) VALUES ('ten_a','A'),('ten_b','B');
INSERT INTO core.principals (id, type, issuer, subject, display_name) VALUES
  ('ana','USER','https://idp.example','ana','Ana'),('bo','USER','https://idp.example','bo','Bo'),('cy','USER','https://idp.example','cy','Cy'),('root','USER','https://idp.example','root','Root');
INSERT INTO core.tenant_members VALUES ('ten_a','ana'),('ten_a','bo'),('ten_b','cy');
INSERT INTO registry.implementations (implementation_id, version, package_digest, manifest) VALUES
  ('fake','0.1.0','` + digest + `','{"contracts":[{"domain":"ci","range":">=1.0 <2.0"}]}');
INSERT INTO registry.instances (id, implementation_id, implementation_version, display_name, base_url, worker_zone, collector_vault_ref, executor_vault_ref, state) VALUES
  ('east','fake','0.1.0','East','https://east.example','z1','v1','v2','ACTIVE'),('west','fake','0.1.0','West','https://west.example','z2','v3','v4','ACTIVE');
INSERT INTO registry.scope_claims (instance_id, tenant_id, native_scope, scope_path) VALUES ('east','ten_a','payments','/payments/'),('east','ten_b','retail','/retail/');
INSERT INTO catalog.teams (id, tenant_id, external_key, display_name, membership_source) VALUES ('team_a','ten_a','t','T','CATALOG'),('team_b','ten_b','t','T','CATALOG');
INSERT INTO catalog.applications (id, tenant_id, external_key, display_name) VALUES ('app_a','ten_a','a','A'),('app_a2','ten_a','a2','A2'),('app_b','ten_b','a','B');
INSERT INTO catalog.components (id, tenant_id, application_id, owner_team_id, external_key, display_name, lifecycle, catalog_revision) VALUES
  ('comp_a','ten_a','app_a','team_a','c','C','PRODUCTION','1'),('comp_a2','ten_a','app_a2','team_a','c2','C2','PRODUCTION','1'),('comp_b','ten_b','app_b','team_b','c','C','PRODUCTION','1');
INSERT INTO inventory.resources (id, kind, tenant_id, instance_id, native_id, display_name, mapping_status) VALUES
  ('pipe_a','PIPELINE','ten_a','east','payments/billing','Billing','MAPPED'),('pipe_a2','PIPELINE','ten_a','east','payments/ledger','Ledger','MAPPED'),('pipe_b','PIPELINE','ten_b','east','retail/shop','Shop','MAPPED');
INSERT INTO access.roles (id, tenant_id, display_name) VALUES ('viewer',NULL,'Viewer'),('runner',NULL,'Runner');
INSERT INTO access.role_permissions VALUES ('viewer','ci.pipeline-runs.read'),('runner','ci.pipeline-runs.create');
INSERT INTO access.role_assignments (id, tenant_id, role_id, assignee_type, principal_id, scope_type, created_by) VALUES
  ('asg_view','ten_a','viewer','PRINCIPAL','ana','TENANT','root'),('asg_run','ten_a','runner','PRINCIPAL','ana','TENANT','root'),('asg_b','ten_b','viewer','PRINCIPAL','cy','TENANT','root');
`
