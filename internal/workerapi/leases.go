package workerapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/coolguy1771/signalbox/api/worker"

	verify "github.com/coolguy1771/signalbox-sdk/decision"

	"github.com/coolguy1771/signalbox-core/internal/auth"
	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

// errUnsignable means that core cannot state what a task is allowed to do.
var errUnsignable = errors.New("no decision can be signed for this task")

// CreateTaskLease waits for a task and leases it.
func (a *API) CreateTaskLease(ctx context.Context, req worker.CreateTaskLeaseRequestObject) (worker.CreateTaskLeaseResponseObject, error) {
	wait := defaultWait
	if req.Body.WaitSeconds != nil {
		wait = int(*req.Body.WaitSeconds)
	}
	deadline := time.NewTimer(time.Duration(wait) * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(pollInterval)
	defer poll.Stop()
	for {
		lease, err := a.tryLease(ctx, req.Body)
		if err != nil {
			return nil, err
		}
		if lease != nil {
			return worker.CreateTaskLease201JSONResponse{Body: *lease, Headers: worker.CreateTaskLease201ResponseHeaders{ETag: etag(lease)}}, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-deadline.C:
			return worker.CreateTaskLease204Response{}, nil
		case <-poll.C:
		}
	}
}

func (a *API) tryLease(ctx context.Context, body *worker.TaskLeaseCreate) (*worker.TaskLease, error) {
	id := auth.From(ctx)
	var lease *worker.TaskLease
	var leased query.LedgerTask
	err := a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
		instances, err := q.GetSessionInstances(ctx, query.GetSessionInstancesParams{ID: body.SessionId, WorkloadSubject: id.Subject})
		if errors.Is(err, pgx.ErrNoRows) {
			return httpapi.Forbidden("SESSION_EXPIRED")
		}
		if err != nil {
			return fmt.Errorf("find session: %w", err)
		}
		// ledger.lease_task serves every instance of the session, so a request for only
		// some of them cannot be honored.
		if !slices.Equal(slices.Compact(slices.Sorted(slices.Values(body.InstanceIds))), instances) {
			return unprocessable("INSTANCES_DIFFER_FROM_SESSION")
		}
		leased, err = q.LeaseTask(ctx, query.LeaseTaskParams{SessionID: body.SessionId, LeaseSeconds: leaseSeconds})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lease task: %w", err)
		}
		lease, err = a.describe(ctx, q, id.WorkerZone, leased)
		return err
	})
	if errors.Is(err, errUnsignable) {
		// The rollback returned the task to the queue. Move it back, or it would block
		// every task behind it.
		slog.ErrorContext(ctx, "task cannot be leased", "task_id", leased.ID, "error", err)
		return nil, a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
			return q.PostponeTask(ctx, leased.ID)
		})
	}
	return lease, err
}

// describe builds the lease and signs the decision that authorizes it.
func (a *API) describe(ctx context.Context, q *query.Queries, zone string, t query.LedgerTask) (*worker.TaskLease, error) {
	if t.LeaseID == nil || t.LeaseExpiresAt == nil {
		return nil, fmt.Errorf("task %s is not leased", t.ID)
	}
	expires := *t.LeaseExpiresAt
	lease := &worker.TaskLease{
		Id: *t.LeaseID, Object: worker.TaskLeaseObjectTASKLEASE, TaskId: t.ID, InstanceId: t.InstanceID,
		Generation: t.Generation, Phase: t.Phase, DeadlineAt: t.DeadlineAt.UTC(), LeaseExpiresAt: expires.UTC(),
		Revision: strconv.FormatInt(expires.UnixMicro(), 10),
	}
	if err := lease.Payload.UnmarshalJSON(t.Payload); err != nil {
		return nil, fmt.Errorf("%w: payload: %w", errUnsignable, err)
	}
	capability, target, err := verify.Describe(lease.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnsignable, err)
	}
	digest, err := verify.PayloadDigest(t.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnsignable, err)
	}
	if t.OperationID == nil {
		// Retrievals and discovery have no operation that records who may do what.
		// They need the visibility rules in section 6 of the design first.
		return nil, fmt.Errorf("%w: only operations are supported", errUnsignable)
	}
	op, err := q.GetOperationForDecision(ctx, *t.OperationID)
	if err != nil {
		return nil, fmt.Errorf("load operation: %w", err)
	}
	if op.Capability != capability {
		return nil, fmt.Errorf("%w: operation allows %s but the payload needs %s", errUnsignable, op.Capability, capability)
	}
	claims := worker.DecisionClaims{
		Iss: a.baseURL, Aud: zone, Exp: int(expires.Unix()), Jti: uuid.NewString(),
		TaskId: t.ID, Generation: t.Generation, InstanceId: t.InstanceID, NativeTarget: target, InputDigest: digest,
		TenantId: op.TenantID, PrincipalId: op.RequestedBy, Capability: op.Capability, IdentityMode: worker.DecisionClaimsIdentityMode(op.IdentityMode),
		GrantId: op.GrantID, PolicyRevision: op.PolicyRevision,
	}
	lease.RequiresSubmission = t.Phase == "EXECUTE"
	lease.Decision, err = a.signer.Sign(claims)
	return lease, err
}

// RenewTaskLease extends a current lease and signs its decision again.
func (a *API) RenewTaskLease(ctx context.Context, req worker.RenewTaskLeaseRequestObject) (worker.RenewTaskLeaseResponseObject, error) {
	id := auth.From(ctx)
	var lease *worker.TaskLease
	err := a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
		t, err := q.LockLeasedTask(ctx, query.LockLeasedTaskParams{LeaseID: req.LeaseId, WorkloadSubject: id.Subject})
		if errors.Is(err, pgx.ErrNoRows) {
			return httpapi.NotFound()
		}
		if err != nil {
			return fmt.Errorf("find lease: %w", err)
		}
		if t.LeaseExpiresAt == nil || req.Params.IfMatch != strconv.Quote(strconv.FormatInt(t.LeaseExpiresAt.UnixMicro(), 10)) {
			return &httpapi.Problem{Status: http.StatusPreconditionFailed, Code: "REVISION_MISMATCH"}
		}
		expires, err := q.RenewLease(ctx, query.RenewLeaseParams{TaskID: t.ID, LeaseID: req.LeaseId, Generation: req.Body.Generation, Seconds: req.Body.ExtendSeconds})
		if err != nil {
			return fmt.Errorf("renew lease: %w", err)
		}
		t.LeaseExpiresAt = &expires
		lease, err = a.describe(ctx, q, id.WorkerZone, t)
		return err
	})
	if err != nil {
		return nil, err
	}
	return worker.RenewTaskLease200JSONResponse{Body: *lease, Headers: worker.RenewTaskLease200ResponseHeaders{ETag: etag(lease)}}, nil
}

func etag(l *worker.TaskLease) *string {
	tag := strconv.Quote(l.Revision)
	return &tag
}

// VerifyLease tells the vault whether a lease may use a credential right now.
func (a *API) VerifyLease(ctx context.Context, req worker.VerifyLeaseRequestObject) (worker.VerifyLeaseResponseObject, error) {
	id, body := auth.From(ctx), req.Body
	var v worker.LeaseVerification
	err := a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
		l, err := q.GetLeaseForVerification(ctx, query.GetLeaseForVerificationParams{
			LeaseID: body.LeaseId, Generation: body.Generation, TaskID: body.TaskId, InstanceID: body.InstanceId, WorkerZone: id.WorkerZone,
		})
		if errors.Is(err, pgx.ErrNoRows) {
			return unprocessable("UNKNOWN_LEASE")
		}
		if err != nil {
			return fmt.Errorf("find lease: %w", err)
		}
		v.IdentityMode = worker.LeaseVerificationIdentityMode(l.IdentityMode)
		if !l.IsCurrent || l.PrincipalState != "ACTIVE" || (l.OperationState != "RUNNING" && l.OperationState != "RECONCILING") {
			return nil
		}
		ref := l.ExecutorVaultRef
		if l.GrantID != nil {
			if body.GrantId == nil || *body.GrantId != *l.GrantID || l.GrantState == nil || *l.GrantState != "ACTIVE" {
				return nil
			}
			ref = l.GrantVaultRef
		}
		v.Active, v.VaultRef, v.ValidUntil = ref != nil, ref, l.LeaseExpiresAt
		return nil
	})
	if err != nil {
		return nil, err
	}
	return worker.VerifyLease200JSONResponse{Body: v}, nil
}
