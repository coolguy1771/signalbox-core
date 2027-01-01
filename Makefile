# renovate: datasource=go depName=golang.org/x/vuln
GOVULNCHECK_VERSION := v1.11.0
# renovate: datasource=go depName=github.com/sqlc-dev/sqlc
SQLC_VERSION := v1.32.0

SQLC := go run github.com/sqlc-dev/sqlc/cmd/sqlc@$(SQLC_VERSION)
MIGRATIONS := internal/postgres/migrations

.DEFAULT_GOAL := check
.PHONY: check build test lint vuln tidy snapshot generate generated migration

check: lint generated test vuln ## Everything CI runs

build:
	go build -trimpath -o bin/ ./cmd/...

generate: ## Go code from the SQL in internal/postgres
	$(SQLC) generate

generated: ## Fails if the generated code is out of date
	$(SQLC) diff

migration: ## A new empty migration: make migration name=add_something
	@test -n "$(name)" || { echo "usage: make migration name=add_something" >&2; exit 2; }
	go run github.com/pressly/goose/v3/cmd/goose@$$(go list -m -f '{{.Version}}' github.com/pressly/goose/v3) -dir $(MIGRATIONS) -s create $(name) sql

test:
	go test -race ./...

lint:
	golangci-lint run --allow-parallel-runners
	go mod tidy -diff

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

tidy:
	go mod tidy

snapshot: ## Binaries and images as a release would build them, not published
	goreleaser release --snapshot --clean --skip=sign,sbom
