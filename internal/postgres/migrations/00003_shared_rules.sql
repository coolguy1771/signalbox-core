-- +goose Up
-- +goose StatementBegin
-- Rules that several queries share. Each one is written once, here.
--
-- They run with the caller's rights, so row-level security still applies. PostgreSQL
-- merges a function into the calling query only if it is one STABLE SELECT that returns
-- a set, without SECURITY DEFINER or SET. TestSharedRulesAreInlined checks this.

-- The teams that a person belongs to. p_groups are identity provider groups.
CREATE FUNCTION catalog.teams_of(p_tenant text, p_principal text, p_groups text[]) RETURNS SETOF catalog.teams LANGUAGE sql STABLE AS $$
  SELECT t.* FROM catalog.teams t
  WHERE t.tenant_id = p_tenant AND CASE t.membership_source
    WHEN 'IDENTITY_PROVIDER' THEN t.idp_group_id = ANY (p_groups)
    ELSE EXISTS (SELECT 1 FROM catalog.team_members m WHERE m.team_id = t.id AND m.principal_id = p_principal AND m.state = 'ACTIVE') END
$$;

-- The role assignments that count for a person. Conditions and environment scopes are
-- not evaluated yet, so an assignment that has one grants nothing. The tenant is
-- compared here as well as by row-level security, because platform_system sees every
-- tenant.
CREATE FUNCTION access.usable_assignments(p_tenant text, p_principal text, p_groups text[]) RETURNS SETOF access.role_assignments LANGUAGE sql STABLE AS $$
  SELECT a.* FROM access.role_assignments a
  WHERE a.tenant_id = p_tenant AND a.state = 'ACTIVE' AND (a.expires_at IS NULL OR a.expires_at > now())
    AND a.conditions IS NULL
    AND a.scope_type IN ('TENANT', 'APPLICATION', 'COMPONENT')
    AND (a.principal_id = p_principal OR a.idp_group_id = ANY (p_groups)
      OR a.team_id IN (SELECT t.id FROM catalog.teams_of(p_tenant, p_principal, p_groups) t))
$$;

-- The guardrails that name a permission. Their conditions are not evaluated yet, so
-- any row denies it.
CREATE FUNCTION access.guardrails_on(p_tenant text, p_permission text) RETURNS SETOF access.guardrails LANGUAGE sql STABLE AS $$
  SELECT g.* FROM access.guardrails g
  WHERE (g.tenant_id IS NULL OR g.tenant_id = p_tenant) AND p_permission = ANY (g.permissions)
$$;

-- The runs that a person may see, given where they hold the read permission. An
-- unmapped pipeline counts as restricted. A restricted one needs a current provider
-- confirmation or a named exception. Filter and count only what this returns, so that
-- totals and page sizes reveal nothing.
CREATE FUNCTION inventory.visible_runs(p_tenant_wide boolean, p_applications text[], p_components text[], p_principal text) RETURNS SETOF inventory.pipeline_runs LANGUAGE sql STABLE AS $$
  SELECT r.* FROM inventory.pipeline_runs r
  JOIN inventory.resources p ON p.id = r.pipeline_id
  JOIN catalog.components c ON c.id = r.component_id
  WHERE (p_tenant_wide OR c.application_id = ANY (p_applications) OR c.id = ANY (p_components))
    AND ((p.mapping_status = 'MAPPED' AND NOT EXISTS (SELECT 1 FROM inventory.resource_restrictions x WHERE x.resource_id = p.id))
      OR EXISTS (SELECT 1 FROM inventory.access_confirmations a
                 WHERE a.resource_id = p.id AND a.principal_id = p_principal AND a.allowed AND a.expires_at > now())
      OR EXISTS (SELECT 1 FROM inventory.restriction_exceptions e JOIN inventory.resource_restrictions x ON x.id = e.restriction_id
                 WHERE x.resource_id = p.id AND e.principal_id = p_principal AND e.expires_at > now()))
$$;

REVOKE EXECUTE ON FUNCTION catalog.teams_of, access.usable_assignments, access.guardrails_on, inventory.visible_runs FROM PUBLIC;
GRANT EXECUTE ON FUNCTION catalog.teams_of, access.usable_assignments, access.guardrails_on, inventory.visible_runs TO platform_api, platform_system;
-- +goose StatementEnd
