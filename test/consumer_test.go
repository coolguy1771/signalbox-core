package test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/coolguy1771/signalbox/api/admin"
	"github.com/coolguy1771/signalbox/api/consumer"

	"github.com/coolguy1771/signalbox-core/internal/httpapi"
)

func (e *env) observedRuns() {
	e.exec(`
		INSERT INTO inventory.pipeline_runs (id, tenant_id, pipeline_id, component_id, instance_id, native_id, origin, status, created_at)
		SELECT 'a' || n, 'ten_a', 'pipe_a', 'comp_a', 'east', 'a/' || n, 'PROVIDER', 'RUNNING', '2026-01-01'::timestamptz + (n / 2) * interval '1 minute' FROM generate_series(1, 7) n;
		INSERT INTO inventory.pipeline_runs (id, tenant_id, pipeline_id, component_id, instance_id, native_id, origin, status) VALUES
		  ('a2_run','ten_a','pipe_a2','comp_a2','east','l/1','PROVIDER','RUNNING'),('b_run','ten_b','pipe_b','comp_b','east','s/1','PROVIDER','RUNNING');`)
}

func ids(body map[string]any) []string {
	var out []string
	for _, item := range body["items"].([]any) {
		out = append(out, item.(map[string]any)["id"].(string))
	}
	return out
}

func TestAuthenticationIsRequired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	target := e.consumer.URL + "/pipeline-runs"
	for name, token := range map[string]string{
		"no token":          "",
		"garbage":           "x.y.z",
		"another audience":  e.token("admin", "ana", claims{"tenant_id": "ten_a", "scope": "platform.read"}),
		"expired":           e.token("consumer", "ana", claims{"tenant_id": "ten_a", "scope": "platform.read", "exp": 1}),
		"no tenant":         e.token("consumer", "ana", claims{"scope": "platform.read"}),
		"not a member":      e.user("ana", "ten_b"),
		"unknown principal": e.user("mallory", "ten_a"),
		"unsigned":          "eyJhbGciOiJub25lIn0." + strings.Split(e.user("ana", "ten_a"), ".")[1] + ".",
	} {
		status, header, body := e.get(target, token)
		assert.Equal(t, http.StatusUnauthorized, status, name)
		assert.Equal(t, "UNAUTHENTICATED", body["code"], name)
		assert.Equal(t, "Bearer", header.Get("WWW-Authenticate"), name)
		assert.Equal(t, "application/problem+json", header.Get("Content-Type"), name)
		assert.Equal(t, header.Get("Request-Id"), body["request_id"], name)
		assert.Equal(t, "nosniff", header.Get("X-Content-Type-Options"), name)
	}
	status, _, body := e.get(target, e.token("consumer", "ana", claims{"tenant_id": "ten_a", "scope": "other"}))
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, "INSUFFICIENT_SCOPE", body["code"])
}

func TestRunsAreVisibleOnlyInScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.observedRuns()
	list := e.consumer.URL + "/pipeline-runs"

	_, _, body := e.get(list, e.user("ana", "ten_a"))
	assert.Len(t, ids(body), 8)
	_, _, body = e.get(list, e.user("cy", "ten_b"))
	assert.Equal(t, []string{"b_run"}, ids(body))

	bo := e.user("bo", "ten_a", "grp_devs")
	status, _, body := e.get(list, bo)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, "PERMISSION_DENIED", body["code"])

	assign := `INSERT INTO access.role_assignments (tenant_id, role_id, assignee_type, idp_group_id, scope_type, application_id, conditions, created_by)
		VALUES ('ten_a','viewer','GROUP','grp_devs',$1,$2,$3,'root')`
	e.exec(assign, "TENANT", nil, `{"all":[]}`)
	status, _, _ = e.get(list, bo)
	assert.Equal(t, http.StatusForbidden, status, "a condition that cannot be evaluated grants nothing")

	e.exec(assign, "APPLICATION", "app_a2", nil)
	_, _, body = e.get(list, bo)
	assert.Equal(t, []string{"a2_run"}, ids(body))
	for _, hidden := range []string{"a1", "b_run", "missing"} {
		status, _, body = e.get(list+"/"+hidden, bo)
		assert.Equal(t, http.StatusNotFound, status, hidden)
		assert.Equal(t, "NOT_FOUND", body["code"], hidden)
	}
}

func TestRestrictedRunsLeaveNoTrace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.observedRuns()
	ana, list := e.user("ana", "ten_a"), e.consumer.URL+"/pipeline-runs"
	visible := func() bool {
		status, _, _ := e.get(list+"/a2_run", ana)
		_, _, body := e.get(list+"?pipeline_id=pipe_a2", ana)
		assert.Equal(t, status == http.StatusOK, len(ids(body)) == 1, "the list and the direct link must agree")
		return status == http.StatusOK
	}
	require.True(t, visible())
	e.exec(`UPDATE inventory.resources SET mapping_status = 'UNASSIGNED' WHERE id = 'pipe_a2'`)
	assert.False(t, visible(), "an unmapped pipeline counts as restricted")
	e.exec(`UPDATE inventory.resources SET mapping_status = 'MAPPED' WHERE id = 'pipe_a2'`)
	e.exec(`INSERT INTO inventory.resource_restrictions (tenant_id, resource_id, reason, created_by) VALUES ('ten_a','pipe_a2','x','root')`)
	assert.False(t, visible())
	e.exec(`INSERT INTO inventory.access_confirmations (tenant_id, principal_id, resource_id, allowed, expires_at) VALUES ('ten_a','ana','pipe_a2',true, now() + interval '4 minutes')`)
	assert.True(t, visible(), "a current provider confirmation opens it")
}

func TestPagesAreStableAndCursorsAreBound(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.observedRuns()
	ana := e.user("ana", "ten_a")
	local := func(link any) string {
		return strings.Replace(link.(string), "https://platform-api.example.com", e.consumer.URL, 1)
	}
	for _, sort := range []string{"-created_at", "created_at"} {
		var seen []string
		next := e.consumer.URL + "/pipeline-runs?component_id=comp_a&limit=3&sort=" + sort
		for next != "" {
			status, _, body := e.get(next, ana)
			require.Equal(t, http.StatusOK, status, body)
			seen = append(seen, ids(body)...)
			next = ""
			if body["next"] != nil {
				next = local(body["next"])
			}
		}
		assert.Len(t, seen, 7, sort)
		assert.ElementsMatch(t, []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7"}, seen, "no run is skipped or repeated")
	}

	_, _, body := e.get(e.consumer.URL+"/pipeline-runs?component_id=comp_a&limit=3", ana)
	next := local(body["next"])
	assert.Equal(t, "STALE", body["coverage"].(map[string]any)["status"], "nothing was swept, so absence is not proven")

	e.exec(`INSERT INTO access.role_assignments (tenant_id, role_id, assignee_type, principal_id, scope_type, created_by) VALUES ('ten_a','viewer','PRINCIPAL','bo','TENANT','root')`)
	for name, attempt := range map[string][2]string{
		"another caller": {next, e.user("bo", "ten_a")},
		"another filter": {strings.Replace(next, "component_id=comp_a", "component_id=comp_a2", 1), ana},
		"tampered":       {strings.Replace(next, "cursor=", "cursor=AAAA", 1), ana},
	} {
		status, _, body := e.get(attempt[0], attempt[1])
		assert.Equal(t, http.StatusBadRequest, status, name)
		assert.Equal(t, "INVALID_CURSOR", body["code"], name)
	}
}

func TestInputIsValidatedAgainstTheSpecification(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana", "ten_a")
	for _, query := range []string{"limit=0", "limit=101", "status=NOPE", "revision=main", "sort=status"} {
		status, _, body := e.get(e.consumer.URL+"/pipeline-runs?"+query, ana)
		assert.Equal(t, http.StatusBadRequest, status, query)
		assert.Equal(t, "INVALID_PARAMETER", body["code"], query)
	}
	status, _, _ := e.get(e.consumer.URL+"/nope", ana)
	assert.Equal(t, http.StatusNotFound, status)

	// Declared but unfinished operations answer 501, and only to an allowed caller.
	status, _, body := e.get(e.consumer.URL+"/search-results?q=billing", ana)
	assert.Equal(t, http.StatusNotImplemented, status, body)
	status, _, _ = e.get(e.consumer.URL+"/pipelines", ana)
	assert.Equal(t, http.StatusForbidden, status)
}

func TestPrincipalAndAdministration(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	status, _, body := e.get(e.consumer.URL+"/principals/me", e.user("ana", "ten_a"))
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, []any{"ci.pipeline-runs.create", "ci.pipeline-runs.read"}, body["permissions"])
	assert.Equal(t, []any{}, body["team_ids"])

	token := e.token("admin", "ana", claims{"tenant_id": "ten_a", "scope": "platform.admin"})
	status, _, body = e.get(e.admin.URL+"/roles", token)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, "PERMISSION_DENIED", body["code"])
	status, _, body = e.get(e.admin.URL+"/provider-instances", token)
	assert.Equal(t, http.StatusForbidden, status)
	assert.Equal(t, "INSTALLATION_AUTHORITY_REQUIRED", body["code"])
}

func TestPermissionCatalog(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, load := range []func() (*openapi3.T, error){consumer.GetSpec, admin.GetSpec} {
		spec, err := load()
		require.NoError(t, err)
		for id, op := range httpapi.Operations(spec) {
			if op.Permission != "" {
				assert.Equal(t, "1", e.text(`SELECT count(*)::text FROM access.permissions WHERE id = $1`, op.Permission), "%s needs %s", id, op.Permission)
			}
		}
	}
}
