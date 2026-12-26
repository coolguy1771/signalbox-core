-- Every query here reads inventory.visible_runs and never inventory.pipeline_runs.

-- name: GetPipelineRun :one
SELECT r.id, r.pipeline_id, r.component_id, r.status, r.conclusion, r.attempt, r.requested_revision, r.actual_revision,
       r.revision_match, r.origin, r.operation_id, r.created_at, r.started_at, r.completed_at,
       r.instance_id, r.native_id, r.native_url, r.observed_at, o.identity_mode
FROM inventory.visible_runs(@tenant_wide, @applications::text[], @components::text[], @principal_id) r
LEFT JOIN ledger.operations o ON o.id = r.operation_id
WHERE r.id = @id::text;

-- name: ListPipelineRunsNewestFirst :many
-- Keep the filters the same as in ListPipelineRunsOldestFirst. A sort order that is a
-- parameter could not use an index.
SELECT r.id, r.pipeline_id, r.component_id, r.status, r.conclusion, r.attempt, r.requested_revision, r.actual_revision,
       r.revision_match, r.origin, r.operation_id, r.created_at, r.started_at, r.completed_at,
       r.instance_id, r.native_id, r.native_url, r.observed_at, o.identity_mode
FROM inventory.visible_runs(@tenant_wide, @applications::text[], @components::text[], @principal_id) r
JOIN catalog.components c ON c.id = r.component_id
LEFT JOIN ledger.operations o ON o.id = r.operation_id
WHERE (sqlc.narg(application_id)::text IS NULL OR c.application_id = sqlc.narg(application_id))
  AND (sqlc.narg(component_id)::text IS NULL OR r.component_id = sqlc.narg(component_id))
  AND (sqlc.narg(pipeline_id)::text IS NULL OR r.pipeline_id = sqlc.narg(pipeline_id))
  AND (sqlc.narg(revision)::text IS NULL OR r.requested_revision = sqlc.narg(revision) OR r.actual_revision = sqlc.narg(revision))
  AND (sqlc.narg(status)::text IS NULL OR r.status = sqlc.narg(status))
  AND (sqlc.narg(after_time)::timestamptz IS NULL OR (r.created_at, r.id::text) < (sqlc.narg(after_time), @after_id::text))
ORDER BY r.created_at DESC, r.id::text DESC
LIMIT @max_rows;

-- name: ListPipelineRunsOldestFirst :many
SELECT r.id, r.pipeline_id, r.component_id, r.status, r.conclusion, r.attempt, r.requested_revision, r.actual_revision,
       r.revision_match, r.origin, r.operation_id, r.created_at, r.started_at, r.completed_at,
       r.instance_id, r.native_id, r.native_url, r.observed_at, o.identity_mode
FROM inventory.visible_runs(@tenant_wide, @applications::text[], @components::text[], @principal_id) r
JOIN catalog.components c ON c.id = r.component_id
LEFT JOIN ledger.operations o ON o.id = r.operation_id
WHERE (sqlc.narg(application_id)::text IS NULL OR c.application_id = sqlc.narg(application_id))
  AND (sqlc.narg(component_id)::text IS NULL OR r.component_id = sqlc.narg(component_id))
  AND (sqlc.narg(pipeline_id)::text IS NULL OR r.pipeline_id = sqlc.narg(pipeline_id))
  AND (sqlc.narg(revision)::text IS NULL OR r.requested_revision = sqlc.narg(revision) OR r.actual_revision = sqlc.narg(revision))
  AND (sqlc.narg(status)::text IS NULL OR r.status = sqlc.narg(status))
  AND (sqlc.narg(after_time)::timestamptz IS NULL OR (r.created_at, r.id::text) > (sqlc.narg(after_time), @after_id::text))
ORDER BY r.created_at ASC, r.id::text ASC
LIMIT @max_rows;

-- name: ListRunCoverage :many
-- How fresh the index is for each instance. swept is false if any scope was never
-- read, and then observed_at means nothing.
SELECT i.id, COALESCE(min(d.last_observed_at), 'epoch')::timestamptz AS observed_at, bool_and(d.last_observed_at IS NOT NULL)::boolean AS swept
FROM registry.instances i
LEFT JOIN registry.scope_claims s ON s.instance_id = i.id
LEFT JOIN inventory.discovery_checkpoints d ON d.instance_id = i.id AND d.native_scope = s.native_scope AND d.kind = 'PIPELINE_RUN'
WHERE i.state <> 'RETIRED'
GROUP BY i.id ORDER BY i.id;
