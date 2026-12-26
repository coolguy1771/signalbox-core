package test

import (
	"context"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/coolguy1771/signalbox-core/internal/dispatch"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

func TestTeamsGrantAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.exec(`
		INSERT INTO catalog.teams (id, tenant_id, external_key, display_name, membership_source, idp_group_id) VALUES ('team_idp','ten_a','i','I','IDENTITY_PROVIDER','grp_devs');
		INSERT INTO access.role_assignments (tenant_id, role_id, assignee_type, team_id, scope_type, created_by) VALUES
		  ('ten_a','viewer','TEAM','team_a','TENANT','root'),('ten_a','runner','TEAM','team_idp','TENANT','root');`)
	me := func(groups ...string) (permissions, teams any) {
		status, _, body := e.get(e.consumer.URL+"/principals/me", e.user("bo", "ten_a", groups...))
		require.Equal(t, http.StatusOK, status, body)
		return body["permissions"], body["team_ids"]
	}
	permissions, teams := me()
	assert.Equal(t, []any{}, permissions)
	assert.Equal(t, []any{}, teams)

	permissions, teams = me("grp_devs")
	assert.Equal(t, []any{"ci.pipeline-runs.create"}, permissions)
	assert.Equal(t, []any{"team_idp"}, teams)

	e.exec(`INSERT INTO catalog.team_members (tenant_id, team_id, principal_id, state) VALUES ('ten_a','team_a','bo','ACTIVE')`)
	permissions, teams = me()
	assert.Equal(t, []any{"ci.pipeline-runs.read"}, permissions)
	assert.Equal(t, []any{"team_a"}, teams)

	e.exec(`INSERT INTO access.guardrails (display_name, permissions, scope, deny_when, reason) VALUES ('freeze','{ci.pipeline-runs.read}','{}','{}','x')`)
	permissions, _ = me()
	assert.Equal(t, []any{}, permissions, "a guardrail overrides every role")
}

func TestDispatcherQueries(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.queueRun()
	system := func(fn func(context.Context, *query.Queries)) {
		require.NoError(t, e.system.InTx(t.Context(), postgres.Scope{}, func(q *query.Queries) error {
			fn(t.Context(), q)
			return nil
		}))
	}
	system(func(ctx context.Context, q *query.Queries) {
		open, err := q.CountOpenOperations(ctx)
		require.NoError(t, err)
		assert.Equal(t, []query.CountOpenOperationsRow{{State: "QUEUED", Operations: 1}}, open)
		ages, err := q.ListQueueAges(ctx)
		require.NoError(t, err)
		require.Len(t, ages, 1)
		assert.Equal(t, "east", ages[0].InstanceID)
		assert.GreaterOrEqual(t, ages[0].Seconds, 0.0)

		require.NoError(t, q.PostponeTask(ctx, "task_1"))
		ages, err = q.ListQueueAges(ctx)
		require.NoError(t, err)
		assert.Empty(t, ages, "a postponed task is not waiting")
	})
	for name, run := range map[string]func(*query.Queries, context.Context) error{
		"publish": (*query.Queries).PublishEvents, "purge": (*query.Queries).Purge,
	} {
		require.NoError(t, dispatch.Once(t.Context(), e.system, name, run), name)
	}

	e.exec(`UPDATE ledger.tasks SET available_at = now() WHERE id = 'task_1'`)
	e.leaseAndDie("w1")
	e.exec(`UPDATE ledger.tasks SET lease_expires_at = now() - interval '1 second' WHERE id = 'task_1'`)
	require.NoError(t, dispatch.Once(t.Context(), e.system, "expire", (*query.Queries).ExpireLeases))
	assert.Equal(t, "READY", e.text(`SELECT state FROM ledger.tasks WHERE id = 'task_1'`))
}

// PostgreSQL merges the shared rules into the calling query only while they stay simple.
// Otherwise it runs them on their own first, over every row of the tenant.
func TestSharedRulesAreInlined(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	tx, err := e.sql.Begin(t.Context())
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	_, err = tx.Exec(t.Context(), `SELECT set_config('role', 'platform_api', true), set_config('app.tenant_id', 'ten_a', true)`)
	require.NoError(t, err)
	for _, q := range []string{
		`SELECT * FROM catalog.teams_of('ten_a', 'ana', '{}')`,
		`SELECT * FROM access.usable_assignments('ten_a', 'ana', '{}')`,
		`SELECT * FROM inventory.visible_runs(true, '{}', '{}', 'ana') ORDER BY created_at DESC LIMIT 5`,
		`SELECT * FROM access.role_permissions rp WHERE NOT EXISTS (SELECT 1 FROM access.guardrails_on('ten_a', rp.permission_id))`,
	} {
		rows, err := tx.Query(t.Context(), "EXPLAIN (VERBOSE) "+q)
		require.NoError(t, err)
		plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		for _, line := range plan {
			assert.NotRegexp(t, `Function Scan|teams_of\(|usable_assignments\(|visible_runs\(|guardrails_on\(`, line, q)
		}
	}
}
