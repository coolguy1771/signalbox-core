package workerapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/jackc/pgx/v5"

	"github.com/coolguy1771/signalbox/api/worker"

	"github.com/coolguy1771/signalbox-core/internal/auth"
	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

// contracts are the domain contract versions that this release speaks.
var contracts = map[string]*semver.Version{
	"ci":  semver.MustParse("1.0.0"),
	"scm": semver.MustParse("1.0.0"),
}

type contract = struct {
	Domain  string `json:"domain"`
	Version string `json:"version"`
}

// CreateWorkerSession opens a session for an approved package in the caller's zone.
func (a *API) CreateWorkerSession(ctx context.Context, req worker.CreateWorkerSessionRequestObject) (worker.CreateWorkerSessionResponseObject, error) {
	id, body := auth.From(ctx), req.Body
	if body.WorkerZone != id.WorkerZone {
		return nil, httpapi.Forbidden("INSTANCE_NOT_ALLOWED")
	}
	instances := slices.Compact(slices.Sorted(slices.Values(body.InstanceIds)))
	session := worker.WorkerSession{
		Object: worker.WorkerSessionObjectWORKERSESSION, InstanceIds: instances,
		HeartbeatSeconds: heartbeatSeconds, DecisionKeysUrl: a.baseURL + keysPath,
	}
	err := a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
		manifest, err := q.GetApprovedManifest(ctx, query.GetApprovedManifestParams{
			PackageDigest: body.PackageDigest, ImplementationID: body.ImplementationId, Version: body.ImplementationVersion,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return httpapi.Forbidden("PACKAGE_NOT_APPROVED")
		}
		if err != nil {
			return fmt.Errorf("find implementation: %w", err)
		}
		if session.Contracts, err = negotiate(manifest); err != nil {
			return err
		}

		allowed, err := q.CountServableInstances(ctx, query.CountServableInstancesParams{
			Ids: instances, WorkerZone: id.WorkerZone, ImplementationID: body.ImplementationId, ImplementationVersion: body.ImplementationVersion,
		})
		if err != nil {
			return fmt.Errorf("check instances: %w", err)
		}
		if allowed != int64(len(instances)) {
			return httpapi.Forbidden("INSTANCE_NOT_ALLOWED")
		}
		created, err := q.CreateWorkerSession(ctx, query.CreateWorkerSessionParams{
			WorkloadSubject: id.Subject, WorkerZone: id.WorkerZone, PackageDigest: body.PackageDigest, InstanceIds: instances, Lifetime: sessionLifetime,
		})
		session.Id, session.ExpiresAt = created.ID, created.ExpiresAt
		return err
	})
	if err != nil {
		return nil, err
	}
	return worker.CreateWorkerSession201JSONResponse{Body: session}, nil
}

// negotiate uses the approved manifest and not the ranges in the request, so a
// worker cannot claim a contract that was never reviewed.
func negotiate(manifest []byte) ([]contract, error) {
	var m struct {
		Contracts []struct{ Domain, Range string }
	}
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	agreed := []contract{}
	for _, c := range m.Contracts {
		allowed, err := semver.NewConstraint(c.Range)
		version, known := contracts[c.Domain]
		if err != nil || !known || !allowed.Check(version) {
			return nil, unprocessable("CONTRACT_INCOMPATIBLE")
		}
		agreed = append(agreed, contract{Domain: c.Domain, Version: version.String()})
	}
	return agreed, nil
}

// CreateHeartbeat extends a session and records instance health.
func (a *API) CreateHeartbeat(ctx context.Context, req worker.CreateHeartbeatRequestObject) (worker.CreateHeartbeatResponseObject, error) {
	id := auth.From(ctx)
	beat := worker.Heartbeat{ReceivedAt: time.Now().UTC()}
	err := a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
		extended, err := q.ExtendWorkerSession(ctx, query.ExtendWorkerSessionParams{ID: req.SessionId, WorkloadSubject: id.Subject, Lifetime: sessionLifetime})
		if errors.Is(err, pgx.ErrNoRows) {
			return httpapi.NotFound()
		}
		if err != nil {
			return fmt.Errorf("extend session: %w", err)
		}
		beat.SessionExpiresAt = extended.ExpiresAt
		for _, in := range req.Body.Instances {
			if !slices.Contains(extended.InstanceIds, in.InstanceId) {
				return httpapi.Forbidden("INSTANCE_NOT_ALLOWED")
			}
			if err := q.RecordInstanceHealth(ctx, query.RecordInstanceHealthParams{ID: in.InstanceId, Health: string(in.Health)}); err != nil {
				return fmt.Errorf("record health: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return worker.CreateHeartbeat200JSONResponse{Body: beat}, nil
}
