-- name: GetApprovedManifest :one
SELECT manifest FROM registry.implementations
WHERE package_digest = @package_digest AND implementation_id = @implementation_id AND version = @version AND state = 'APPROVED';

-- name: CountServableInstances :one
SELECT count(*) FROM registry.instances
WHERE id = ANY (@ids::text[]) AND worker_zone = @worker_zone AND implementation_id = @implementation_id
  AND implementation_version = @implementation_version AND state NOT IN ('SUSPENDED', 'RETIRED');

-- name: CreateWorkerSession :one
INSERT INTO ledger.worker_sessions (workload_subject, worker_zone, package_digest, instance_ids, expires_at)
VALUES (@workload_subject, @worker_zone, @package_digest, @instance_ids::text[], now() + @lifetime::interval)
RETURNING id, expires_at;

-- name: ExtendWorkerSession :one
UPDATE ledger.worker_sessions SET last_heartbeat_at = now(), expires_at = now() + @lifetime::interval
WHERE id = @id AND workload_subject = @workload_subject AND expires_at > now()
RETURNING expires_at, instance_ids::text[] AS instance_ids;

-- name: GetSessionInstances :one
SELECT instance_ids::text[] AS instance_ids FROM ledger.worker_sessions
WHERE id = @id AND workload_subject = @workload_subject AND expires_at > now();

-- name: RecordInstanceHealth :exec
-- Every update raises the instance's revision, which administrators use as an ETag. So
-- write only when the health really changed.
UPDATE registry.instances SET health = @health, health_at = now() WHERE id = @id AND health <> @health;
