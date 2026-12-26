-- name: LookupPermission :one
-- Where a person holds one permission.
SELECT COALESCE(bool_or(a.scope_type = 'TENANT'), false)::boolean AS tenant,
       COALESCE(array_agg(DISTINCT a.application_id::text) FILTER (WHERE a.scope_type = 'APPLICATION'), '{}')::text[] AS applications,
       COALESCE(array_agg(DISTINCT a.component_id::text) FILTER (WHERE a.scope_type = 'COMPONENT'), '{}')::text[] AS components
FROM access.usable_assignments(@tenant_id, @principal_id, @groups::text[]) a
JOIN access.role_permissions rp ON rp.role_id = a.role_id
WHERE rp.permission_id = @permission_id::text AND NOT EXISTS (SELECT 1 FROM access.guardrails_on(@tenant_id, rp.permission_id));

-- name: ListPermissions :many
SELECT DISTINCT rp.permission_id::text AS permission_id
FROM access.usable_assignments(@tenant_id, @principal_id, @groups::text[]) a
JOIN access.role_permissions rp ON rp.role_id = a.role_id
WHERE NOT EXISTS (SELECT 1 FROM access.guardrails_on(@tenant_id, rp.permission_id))
ORDER BY 1;

-- name: ListTeams :many
SELECT t.id::text AS id FROM catalog.teams_of(@tenant_id, @principal_id, @groups::text[]) t ORDER BY 1;
