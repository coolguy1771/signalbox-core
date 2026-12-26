-- name: GetOperationForDecision :one
SELECT tenant_id, requested_by, capability, identity_mode, grant_id, policy_revision FROM ledger.operations WHERE id = @id;

-- name: GetOperationAuthority :one
-- groups are the identity provider groups that were recorded at admission.
SELECT o.tenant_id, o.requested_by, o.capability, c.application_id, c.id AS component_id,
       ARRAY(SELECT jsonb_array_elements_text(CASE jsonb_typeof(o.decision_record -> 'groups') WHEN 'array' THEN o.decision_record -> 'groups' ELSE '[]' END))::text[] AS groups
FROM ledger.operations o
LEFT JOIN inventory.pipeline_runs r ON r.id = o.resource_id
LEFT JOIN inventory.resource_mappings m ON m.resource_id = o.resource_id
JOIN catalog.components c ON c.id = COALESCE(r.component_id, m.component_id)
WHERE o.id = @id;

-- name: HoldOperation :exec
-- Stops a running operation that lost its authority before it was submitted.
UPDATE ledger.operations o SET error_code = 'AUTHORITY_CHANGED', state = CASE (SELECT g.state FROM delegation.grants g WHERE g.id = o.grant_id)
  WHEN 'REVOKED' THEN 'CANCELLED' WHEN 'REAUTH_REQUIRED' THEN 'AWAITING_CREDENTIAL' ELSE 'PAUSED' END
WHERE o.id = @id AND o.state = 'RUNNING';

-- name: DescribeCreatedRun :exec
UPDATE inventory.pipeline_runs r
SET native_url = COALESCE(sqlc.narg(native_url), r.native_url), actual_revision = COALESCE(sqlc.narg(actual_revision), r.actual_revision), observed_at = now()
FROM ledger.operations o
WHERE o.id = @operation_id AND o.capability = 'ci.pipeline-runs.create' AND r.id = o.resource_id;
