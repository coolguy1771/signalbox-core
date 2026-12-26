# signalbox-core

| Command | Purpose | Database role |
|---|---|---|
| `signalbox-api` | Consumer, administration and worker APIs, each on its own listener | `platform_api`; `platform_system` for the worker API |
| `signalbox-dispatcher` | Expires leases, publishes events, purges, reports queue metrics | `platform_system` |
| `signalbox-migrate` | Migrations and monthly audit partitions. Run it on every release and at least monthly | schema owner |

An API is served only if its address is set, so each audience can be a separate
deployment that holds only its own database login.

## What works

- **Worker API**: sessions, heartbeats, leases, renewals, submissions, results, lease
  verification, signing keys.
- **Consumer API**: `GET /principals/me`, `GET /pipeline-runs`, `GET /pipeline-runs/{id}`.
- **Everything else** is authenticated, authorized and validated, and answers `501`.
  Tokens do not carry installation authority yet, so those operations answer `403`.

`POST /pipeline-runs` is not implemented, so nothing creates an operation yet; the
tests insert one. It is the natural next step.

## Layout

| Path | Contents |
|---|---|
| `internal/{consumerapi,adminapi,workerapi}` | One package per API |
| `internal/httpapi` | Middleware, problems, server |
| `internal/auth`, `internal/authz` | Who is calling; what they may do |
| `internal/postgres` | Pool, tenant scope |
| `internal/postgres/migrations` | Schema, applied by goose |
| `internal/postgres/queries` | Every SQL statement the services run |
| `internal/postgres/query` | Go code that sqlc generates from the two above. Do not edit |
| `internal/dispatch` | Periodic work |
| `test` | Tests against PostgreSQL in Docker with the real SDK runner |

## Change the database

1. `make migration name=add_something` creates the next goose migration. Never edit a
   migration that was released; add another one. There are no down migrations.
2. Write queries in `internal/postgres/queries`, then run `make generate`.
3. `make check` fails if the generated code is out of date.

A rule that several queries need, such as who may see a run, is a SQL function in a
migration. sqlc cannot share a fragment between queries, and copies would drift apart.
sqlc does not infer the type of a parameter that is compared with a function's column,
so cast it: `r.id = @id::text`.

## Run it

```sh
make -C ../signalbox dev-up
make build
SIGNALBOX_DATABASE_URL='postgres://postgres:dev@localhost:5432/signalbox?sslmode=disable' bin/signalbox-migrate
docker exec -i signalbox-dev-postgres-1 psql -U postgres signalbox < ../signalbox/deploy/dev-logins.sql
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out decision.pem

export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318 SIGNALBOX_PYROSCOPE_URL=http://localhost:4040
SIGNALBOX_API_DATABASE_URL='postgres://signalbox_api:dev@localhost:5432/signalbox?sslmode=disable' \
SIGNALBOX_SYSTEM_DATABASE_URL='postgres://signalbox_system:dev@localhost:5432/signalbox?sslmode=disable' \
SIGNALBOX_CONSUMER_ADDR=127.0.0.1:8080 SIGNALBOX_CONSUMER_URL=http://localhost:8080 \
SIGNALBOX_CURSOR_KEY="$(openssl rand -base64 32)" SIGNALBOX_USER_ISSUER=https://your-idp.example \
SIGNALBOX_WORKER_ADDR=127.0.0.1:8082 SIGNALBOX_WORKER_URL=http://localhost:8082 \
SIGNALBOX_WORKLOAD_ISSUER=https://your-idp.example SIGNALBOX_DECISION_KEY_FILE=decision.pem \
bin/signalbox-api
```

You need an OpenID Connect issuer. User tokens carry `tenant_id`, `scope` and
optionally `groups`; workload tokens carry `worker_zone` and `scope`.

The full list of settings is in `internal/config/config.go`. Telemetry and profiling
settings are in the README of `signalbox-sdk`.

## Release

Push a tag such as `v0.1.0`. GoReleaser publishes archives and images with checksums, a signature, SBOMs
and provenance. A release fails while `go.mod` still replaces a module with a local
directory. `make snapshot` builds everything locally without publishing.
