package consumerapi

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/coolguy1771/signalbox/api/consumer"

	"github.com/coolguy1771/signalbox-core/internal/authz"
	"github.com/coolguy1771/signalbox-core/internal/httpapi"
	"github.com/coolguy1771/signalbox-core/internal/postgres/query"
)

const (
	readRuns        = "ci.pipeline-runs.read"
	defaultPageSize = 25
	runsStaleAfter  = 2 * time.Minute
	statusComplete  = "COMPLETE"
	statusStale     = "STALE"
	oldestFirst     = consumer.ListPipelineRunsParamsSortCreatedAt
)

// toRun accepts the rows of every run query: they select the same columns, so Go can
// convert one row type to the other.
func toRun(r query.GetPipelineRunRow) consumer.PipelineRun {
	run := consumer.PipelineRun{
		Object: consumer.PipelineRunObjectPIPELINERUN, Id: r.ID, PipelineId: r.PipelineID, ComponentId: r.ComponentID,
		Status: r.Status, Conclusion: r.Conclusion, Attempt: r.Attempt,
		RequestedRevision: r.RequestedRevision, ActualRevision: r.ActualRevision, RevisionMatch: r.RevisionMatch,
		Origin: r.Origin, OperationId: r.OperationID,
		CreatedAt: r.CreatedAt, StartedAt: r.StartedAt, CompletedAt: r.CompletedAt,
	}
	if r.NativeID != nil && r.ObservedAt != nil {
		run.Source = &consumer.NativeSource{InstanceId: r.InstanceID, NativeId: *r.NativeID, NativeUrl: r.NativeURL, ObservedAt: *r.ObservedAt}
	}
	if r.IdentityMode != nil {
		run.ExecutionIdentity = &consumer.ExecutionIdentity{Mode: *r.IdentityMode}
	}
	return run
}

// GetPipelineRun returns one run. A hidden run and a missing run look the same.
func (a *API) GetPipelineRun(ctx context.Context, req consumer.GetPipelineRunRequestObject) (consumer.GetPipelineRunResponseObject, error) {
	var run consumer.PipelineRun
	err := a.inTx(ctx, func(q *query.Queries, s authz.Subject) error {
		g, err := authz.Lookup(ctx, q, s, readRuns)
		if err != nil {
			return err
		}
		row, err := q.GetPipelineRun(ctx, query.GetPipelineRunParams{
			TenantWide: g.Tenant, Applications: g.Applications, Components: g.Components, PrincipalID: s.PrincipalID, ID: req.PipelineRunId,
		})
		run = toRun(row)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpapi.NotFound()
	}
	if err != nil {
		return nil, fmt.Errorf("get pipeline run: %w", err)
	}
	return consumer.GetPipelineRun200JSONResponse{Body: run}, nil
}

// ListPipelineRuns returns a page of runs across providers, from the index.
func (a *API) ListPipelineRuns(ctx context.Context, req consumer.ListPipelineRunsRequestObject) (consumer.ListPipelineRunsResponseObject, error) {
	p := req.Params
	limit := defaultPageSize
	if p.Limit != nil {
		limit = *p.Limit
	}
	ascending := p.Sort != nil && *p.Sort == oldestFirst

	page := consumer.PipelineRunList{Items: []consumer.PipelineRun{}}
	err := a.inTx(ctx, func(q *query.Queries, s authz.Subject) error {
		g, err := authz.Lookup(ctx, q, s, readRuns)
		if err != nil {
			return err
		}
		slices.Sort(g.Applications)
		slices.Sort(g.Components)
		binding := []any{"listPipelineRuns", s.TenantID, s.PrincipalID, g, p.ApplicationId, p.ComponentId, p.PipelineId, p.Revision, p.Status, ascending}
		var from position
		var fromTime *time.Time
		if p.Cursor != nil {
			at, err := a.cursors.decode(*p.Cursor, binding)
			if err != nil {
				return err
			}
			from, fromTime = *at, &at.CreatedAt
		}

		rows, err := listRuns(ctx, q, ascending, query.ListPipelineRunsNewestFirstParams{
			TenantWide: g.Tenant, Applications: g.Applications, Components: g.Components, PrincipalID: s.PrincipalID,
			ApplicationID: p.ApplicationId, ComponentID: p.ComponentId, PipelineID: p.PipelineId, Revision: p.Revision, Status: (*string)(p.Status),
			AfterTime: fromTime, AfterID: from.ID, MaxRows: int32(limit) + 1, //nolint:gosec // The specification allows at most 100.
		})
		if err != nil {
			return err
		}
		items := make([]consumer.PipelineRun, 0, len(rows))
		for _, r := range rows {
			items = append(items, toRun(r))
		}
		if len(items) > limit {
			items = items[:limit]
			last := items[limit-1]
			next, err := a.cursors.encode(position{CreatedAt: last.CreatedAt, ID: last.Id}, binding)
			if err != nil {
				return err
			}
			link := a.listURL(p, &next)
			page.Next = &link
		}
		page.Items = append(page.Items, items...)
		page.Coverage, err = coverage(ctx, q)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("list pipeline runs: %w", err)
	}
	page.Self = a.listURL(p, p.Cursor)
	return consumer.ListPipelineRuns200JSONResponse{Body: page}, nil
}

func listRuns(ctx context.Context, q *query.Queries, ascending bool, p query.ListPipelineRunsNewestFirstParams) ([]query.GetPipelineRunRow, error) {
	var runs []query.GetPipelineRunRow
	if ascending {
		rows, err := q.ListPipelineRunsOldestFirst(ctx, query.ListPipelineRunsOldestFirstParams(p))
		for _, r := range rows {
			runs = append(runs, query.GetPipelineRunRow(r))
		}
		return runs, err
	}
	rows, err := q.ListPipelineRunsNewestFirst(ctx, p)
	for _, r := range rows {
		runs = append(runs, query.GetPipelineRunRow(r))
	}
	return runs, err
}

func (a *API) listURL(p consumer.ListPipelineRunsParams, cursor *string) string {
	q := url.Values{}
	set := func(name string, v *string) {
		if v != nil {
			q.Set(name, *v)
		}
	}
	set("application_id", p.ApplicationId)
	set("component_id", p.ComponentId)
	set("pipeline_id", p.PipelineId)
	set("revision", p.Revision)
	set("status", (*string)(p.Status))
	set("sort", (*string)(p.Sort))
	set("cursor", cursor)
	if p.Limit != nil {
		q.Set("limit", strconv.Itoa(*p.Limit))
	}
	link := a.baseURL + "/pipeline-runs"
	if len(q) > 0 {
		link += "?" + q.Encode()
	}
	return link
}

// coverage reports how fresh the index is for each instance of the tenant. A scope
// that was never swept makes its instance stale, so an empty page is not taken as
// proof that there are no runs.
func coverage(ctx context.Context, q *query.Queries) (consumer.Coverage, error) {
	c := consumer.Coverage{Status: statusComplete}
	rows, err := q.ListRunCoverage(ctx)
	if err != nil {
		return c, err
	}
	type source = struct {
		InstanceId string     `json:"instance_id"`
		ObservedAt *time.Time `json:"observed_at"`
		Status     string     `json:"status"`
	}
	sources := make([]source, 0, len(rows))
	for _, r := range rows {
		s := source{InstanceId: r.ID, Status: statusStale}
		if r.Swept {
			s.ObservedAt = &r.ObservedAt
			if time.Since(r.ObservedAt) < runsStaleAfter {
				s.Status = statusComplete
			}
		}
		sources = append(sources, s)
	}
	for i, s := range sources {
		if s.Status != statusComplete {
			c.Status = statusStale
		}
		if i == 0 || (c.ObservedAt != nil && (s.ObservedAt == nil || s.ObservedAt.Before(*c.ObservedAt))) {
			c.ObservedAt = s.ObservedAt
		}
	}
	c.Sources = sources
	return c, nil
}
