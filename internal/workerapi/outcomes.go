package workerapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/coolguy1771/signalbox/api/worker"

	"github.com/coolguy1771/signalbox-core/internal/auth"
	"github.com/coolguy1771/signalbox-core/internal/authz"
	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

func ownedAttempt(ctx context.Context, q *query.Queries, taskID string, generation int32) (query.GetOwnedAttemptRow, error) {
	a, err := q.GetOwnedAttempt(ctx, query.GetOwnedAttemptParams{TaskID: taskID, Generation: generation, WorkloadSubject: auth.From(ctx).Subject})
	if errors.Is(err, pgx.ErrNoRows) {
		return a, httpapi.NotFound()
	}
	if err != nil {
		return a, fmt.Errorf("find attempt: %w", err)
	}
	return a, nil
}

// CreateSubmission records that a provider call is about to start. It checks the
// requester's authority again in the same transaction.
func (a *API) CreateSubmission(ctx context.Context, req worker.CreateSubmissionRequestObject) (worker.CreateSubmissionResponseObject, error) {
	body := req.Body
	sub := worker.Submission{Object: worker.SubmissionObjectSUBMISSION, TaskId: req.TaskId, Generation: body.Generation}
	var operation *string
	err := a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
		at, err := ownedAttempt(ctx, q, req.TaskId, body.Generation)
		if err != nil {
			return err
		}
		operation = at.OperationID
		// A repeated request returns the first record, even if authority changed since.
		if at.SubmissionID == nil && at.OperationID != nil {
			if err := stillAllowed(ctx, q, *at.OperationID); err != nil {
				return err
			}
		}
		sub.Id, err = q.RecordSubmission(ctx, query.RecordSubmissionParams{
			TaskID: req.TaskId, LeaseID: body.LeaseId, Generation: body.Generation, TimeoutSeconds: body.CallTimeoutSeconds,
		})
		if err != nil {
			return fmt.Errorf("record submission: %w", err)
		}
		sub.CommittedAt, err = q.GetSubmittedAt(ctx, query.GetSubmittedAtParams{TaskID: req.TaskId, Generation: body.Generation})
		return err
	})
	if errors.Is(err, errAuthority) || postgres.Raised(err) == "AUTHORITY_CHANGED" {
		a.hold(ctx, operation)
		return nil, &httpapi.Problem{Status: http.StatusConflict, Code: "AUTHORITY_CHANGED", Cause: err}
	}
	if err != nil {
		return nil, err
	}
	return worker.CreateSubmission201JSONResponse{Body: sub}, nil
}

var errAuthority = errors.New("the requester no longer holds the permission")

// stillAllowed evaluates the requester's roles again. The database does not store
// identity provider groups, so the groups recorded at admission are used. Removing
// a person from a group therefore takes effect here only when their role
// assignment, team or principal changes too.
func stillAllowed(ctx context.Context, q *query.Queries, operationID string) error {
	o, err := q.GetOperationAuthority(ctx, operationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: the resource has no component", errAuthority)
	}
	if err != nil {
		return fmt.Errorf("load authority: %w", err)
	}
	s := authz.Subject{TenantID: o.TenantID, PrincipalID: o.RequestedBy, Groups: o.Groups}
	g, err := authz.Lookup(ctx, q, s, o.Capability)
	if err != nil {
		return err
	}
	if !g.Covers(o.ApplicationID, o.ComponentID) {
		return errAuthority
	}
	return nil
}

// hold stops an operation that lost its authority before it was submitted. If this
// fails, the lease expires and the next attempt is refused in the same way.
func (a *API) hold(ctx context.Context, operationID *string) {
	if operationID == nil {
		return
	}
	err := a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
		return q.HoldOperation(ctx, *operationID)
	})
	if err != nil {
		slog.ErrorContext(ctx, "could not hold operation", "operation_id", *operationID, "error", err)
	}
}

// inconclusive are failures that say nothing about an earlier write.
var inconclusive = []worker.TaskResultCreateErrorCode{
	worker.TaskResultCreateErrorCodeCREDENTIALREJECTED, worker.TaskResultCreateErrorCodeDECISIONINVALID,
	worker.TaskResultCreateErrorCodeACCESSNOTCONFIRMED, worker.TaskResultCreateErrorCodeINTERNAL,
	worker.TaskResultCreateErrorCodePROVIDERTHROTTLED, worker.TaskResultCreateErrorCodePROVIDERUNAVAILABLE,
}

// CreateTaskResult commits the outcome of a lease.
func (a *API) CreateTaskResult(ctx context.Context, req worker.CreateTaskResultRequestObject) (worker.CreateTaskResultResponseObject, error) {
	body := req.Body
	result := worker.TaskResult{TaskId: req.TaskId, AcceptedAt: time.Now().UTC()}
	err := a.db.InTx(ctx, postgres.Scope{}, func(q *query.Queries) error {
		at, err := ownedAttempt(ctx, q, req.TaskId, body.Generation)
		if err != nil {
			return err
		}
		if at.OperationID == nil {
			return worker.ErrNotImplemented
		}
		var code, nativeID *string
		var retry *int32
		if body.Error != nil {
			// ledger.complete_task would close the operation as FAILED here, although the
			// provider may have acted. Make the worker report AMBIGUOUS instead.
			if at.Phase == "RECONCILE" && slices.Contains(inconclusive, body.Error.Code) {
				return unprocessable("OUTCOME_NOT_ALLOWED")
			}
			code, retry = (*string)(&body.Error.Code), body.Error.RetryAfterSeconds
		}
		if body.Native != nil {
			nativeID = &body.Native.NativeId
		}
		result.OperationState, err = q.CompleteTask(ctx, query.CompleteTaskParams{
			TaskID: req.TaskId, LeaseID: body.LeaseId, Generation: body.Generation, Outcome: string(body.Outcome),
			NativeID: nativeID, ErrorCode: code, RetryAfter: retry,
		})
		if err != nil {
			return fmt.Errorf("complete task: %w", err)
		}
		if body.Native == nil || body.Outcome != worker.TaskResultCreateOutcomeSUCCEEDED {
			return nil
		}
		link := body.Native.NativeUrl
		if link != nil && !sameHost(*link, at.BaseURL) {
			slog.WarnContext(ctx, "native URL dropped: it is not on the instance's host", "task_id", req.TaskId)
			link = nil
		}
		return q.DescribeCreatedRun(ctx, query.DescribeCreatedRunParams{NativeURL: link, ActualRevision: body.Native.ActualRevision, OperationID: *at.OperationID})
	})
	if err != nil {
		return nil, err
	}
	return worker.CreateTaskResult200JSONResponse{Body: result}, nil
}
