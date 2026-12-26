-- name: ScopeTransaction :exec
-- The settings end with the transaction, so a pooled connection cannot leak them.
SELECT set_config('role', @role::text, true), set_config('app.tenant_id', @tenant_id::text, true), set_config('app.principal_id', @principal_id::text, true);

-- name: FindPrincipal :one
-- Row-level security limits both tables to the tenant in scope.
SELECT p.id, p.type, p.display_name
FROM core.principals p, core.tenants t
WHERE p.issuer = @issuer AND p.subject = @subject AND p.state = 'ACTIVE' AND t.state = 'ACTIVE';
