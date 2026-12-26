-- name: LeaseTask :one
SELECT * FROM ledger.lease_task(@session_id, @lease_seconds);

-- name: LockLeasedTask :one
SELECT * FROM ledger.tasks t
WHERE t.lease_id = @lease_id::text
  AND EXISTS (SELECT 1 FROM ledger.worker_sessions s WHERE s.id = t.session_id AND s.workload_subject = @workload_subject)
FOR UPDATE;

-- name: RenewLease :one
SELECT ledger.renew_lease(@task_id, @lease_id, @generation, @seconds)::timestamptz AS lease_expires_at;

-- name: PostponeTask :exec
UPDATE ledger.tasks SET available_at = now() + interval '1 minute' WHERE id = @id AND state = 'READY';

-- name: GetOwnedAttempt :one
-- Ownership comes from the attempt and not from the task, because a finished task
-- forgets its session.
SELECT t.operation_id, a.submission_id, a.phase, i.base_url
FROM ledger.task_attempts a
JOIN ledger.tasks t ON t.id = a.task_id
JOIN ledger.worker_sessions s ON s.id = a.session_id
JOIN registry.instances i ON i.id = t.instance_id
WHERE a.task_id = @task_id AND a.generation = @generation AND s.workload_subject = @workload_subject;

-- name: RecordSubmission :one
SELECT ledger.record_submission(@task_id, @lease_id, @generation, @timeout_seconds) AS submission_id;

-- name: GetSubmittedAt :one
SELECT submitted_at::timestamptz AS submitted_at FROM ledger.task_attempts WHERE task_id = @task_id AND generation = @generation;

-- name: CompleteTask :one
SELECT ledger.complete_task(@task_id, @lease_id, @generation, @outcome, sqlc.narg(native_id), sqlc.narg(error_code), sqlc.narg(retry_after)) AS operation_state;

-- name: GetLeaseForVerification :one
SELECT o.identity_mode, o.state AS operation_state, p.state AS principal_state, o.grant_id, g.state AS grant_state,
       g.vault_ref AS grant_vault_ref, i.executor_vault_ref, t.lease_expires_at,
       COALESCE(t.state = 'LEASED' AND t.lease_id = @lease_id::text AND t.generation = @generation::integer AND t.lease_expires_at > now(), false)::boolean AS is_current
FROM ledger.tasks t
JOIN ledger.operations o ON o.id = t.operation_id
JOIN core.principals p ON p.id = o.requested_by
JOIN registry.instances i ON i.id = t.instance_id
LEFT JOIN delegation.grants g ON g.id = o.grant_id
WHERE t.id = @task_id AND t.instance_id = @instance_id AND i.worker_zone = @worker_zone;
