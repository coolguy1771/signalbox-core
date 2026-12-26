-- name: ExpireLeases :exec
SELECT ledger.expire_leases();

-- name: PublishEvents :exec
SELECT events.publish();

-- name: Purge :exec
SELECT ledger.purge();

-- name: AddAuditPartitions :exec
-- Creates the partitions of this month and of the months after it.
SELECT audit.add_month((now() + make_interval(months => m))::date) FROM generate_series(0, @months::integer) m;

-- name: CountOpenOperations :many
SELECT state, count(*) AS operations FROM ledger.operations WHERE NOT terminal GROUP BY state;

-- name: ListQueueAges :many
SELECT instance_id, extract(epoch FROM now() - min(available_at))::float8 AS seconds FROM ledger.tasks
WHERE state = 'READY' AND available_at <= now() GROUP BY instance_id;
