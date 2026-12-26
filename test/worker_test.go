package test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/coolguy1771/signalbox/api/worker"

	"github.com/coolguy1771/signalbox-sdk/adapter"
	"github.com/coolguy1771/signalbox-sdk/credential"
)

// provider is a fake CI system. It remembers every run it started.
type provider struct {
	mu   sync.Mutex
	runs map[string]int
	fail error // Returned after the run was started, like a lost response.
}

func (*provider) Manifest() adapter.Manifest {
	m := adapter.Manifest{ImplementationId: "fake", Version: "0.1.0"}
	m.Contracts = append(m.Contracts, struct {
		Domain string `json:"domain"`
		Range  string `json:"range"`
	}{"ci", ">=1.0 <2.0"})
	return m
}

func (p *provider) CreatePipelineRun(_ context.Context, _ adapter.Call, task worker.CreateRunTask) (adapter.Native, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.runs[task.CorrelationId]++
	return adapter.Native{ID: "build/" + task.CorrelationId, URL: "https://east.example/1", Revision: task.Revision}, p.fail
}

func (p *provider) FindPipelineRun(_ context.Context, _ adapter.Call, task worker.CreateRunTask) (adapter.Native, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.runs[task.CorrelationId] == 0 {
		return adapter.Native{}, adapter.ErrProvenAbsent
	}
	return adapter.Native{ID: "build/" + task.CorrelationId}, nil
}

func (p *provider) started() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.runs["corr_1"]
}

// queueRun stores what POST /pipeline-runs will store once it exists.
func (e *env) queueRun() {
	e.t.Helper()
	e.exec(`
		BEGIN;
		INSERT INTO inventory.pipeline_runs (id, tenant_id, pipeline_id, component_id, instance_id, operation_id, origin, requested_revision)
		VALUES ('run_1','ten_a','pipe_a','comp_a','east','op_1','PLATFORM','` + sha + `');
		INSERT INTO ledger.operations (id, tenant_id, capability, resource_kind, resource_id, requested_by, instance_id, routing_basis, identity_mode, write_guarantee, contract_version, policy_revision, decision_record, inputs, input_digest, correlation_id)
		VALUES ('op_1','ten_a','ci.pipeline-runs.create','PIPELINE_RUN','run_1','ana','east','PARENT','SERVICE','CORRELATION_LOOKUP','1.0.0','rbac-1','{}','{}','` + digest + `','corr_1');
		INSERT INTO ledger.tasks (id, tenant_id, operation_id, instance_id, kind, payload, deadline_at)
		VALUES ('task_1','ten_a','op_1','east','CREATE_PIPELINE_RUN','{"kind":"CREATE_PIPELINE_RUN","correlation_id":"corr_1","native_pipeline_id":"payments/billing","ref":"refs/heads/main","revision":"` + sha + `","revision_policy":"VERIFY","inputs":{"n":1}}', now() + interval '1 hour');
		UPDATE ledger.operations SET state = 'QUEUED' WHERE id = 'op_1';
		COMMIT;`)
}

func (e *env) operation() string {
	return e.text(`SELECT state FROM ledger.operations WHERE id = 'op_1'`)
}

// startWorker runs the real SDK runner until the test ends.
func (e *env) startWorker(p *provider) {
	e.t.Helper()
	creds := e.t.TempDir()
	require.NoError(e.t, os.MkdirAll(filepath.Join(creds, "east"), 0o700))
	require.NoError(e.t, os.WriteFile(filepath.Join(creds, "east", "SERVICE"), []byte("robot:token"), 0o600))
	cfg := adapter.Config{
		CoreURL: e.worker.URL, DecisionIssuer: e.worker.URL, Zone: "z1", PackageDigest: digest, Concurrency: 1, CallTimeout: 5 * time.Second,
		TokenFile: e.tokenFile(e.workerToken("w1", "z1")), AllowInsecure: true,
	}
	backend := httptest.NewServer(http.NotFoundHandler())
	e.t.Cleanup(backend.Close)
	runner, err := adapter.NewRunner(cfg, p, credential.Files{Dir: creds}, []adapter.InstanceConfig{{ID: "east", BaseURL: backend.URL}})
	require.NoError(e.t, err)
	ctx, cancel := context.WithCancel(e.t.Context())
	done := make(chan error, 1)
	go func() { done <- runner.Run(ctx) }()
	e.t.Cleanup(func() {
		cancel()
		assert.NoError(e.t, <-done)
	})
}

// doomed is a worker that stops partway through the protocol.
type doomed struct {
	e     *env
	api   *worker.ClientWithResponses
	lease worker.TaskLease
}

func (e *env) client(subject, zone string) *worker.ClientWithResponses {
	e.t.Helper()
	token := e.workerToken(subject, zone)
	c, err := worker.NewClientWithResponses(e.worker.URL, worker.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+token)
		return nil
	}))
	require.NoError(e.t, err)
	return c
}

func (e *env) session(c *worker.ClientWithResponses, zone string, instances ...string) *worker.CreateWorkerSessionResponse {
	e.t.Helper()
	body := worker.WorkerSessionCreate{WorkerZone: zone, ImplementationId: "fake", ImplementationVersion: "0.1.0", PackageDigest: digest, InstanceIds: instances}
	body.Contracts = []struct {
		Domain string `json:"domain"`
		Range  string `json:"range"`
	}{}
	res, err := c.CreateWorkerSessionWithResponse(e.t.Context(), nil, body)
	require.NoError(e.t, err)
	return res
}

func (e *env) leaseAndDie(subject string) *doomed {
	e.t.Helper()
	d := &doomed{e: e, api: e.client(subject, "z1")}
	s := e.session(d.api, "z1", "east")
	require.NotNil(e.t, s.JSON201, string(s.Body))
	res, err := d.api.CreateTaskLeaseWithResponse(e.t.Context(), nil, worker.TaskLeaseCreate{SessionId: s.JSON201.Id, InstanceIds: []string{"east"}})
	require.NoError(e.t, err)
	require.NotNil(e.t, res.JSON201, string(res.Body))
	d.lease = *res.JSON201
	return d
}

func (d *doomed) submit() *worker.CreateSubmissionResponse {
	d.e.t.Helper()
	res, err := d.api.CreateSubmissionWithResponse(d.e.t.Context(), d.lease.TaskId, nil, worker.SubmissionCreate{LeaseId: d.lease.Id, Generation: d.lease.Generation, CallTimeoutSeconds: 5})
	require.NoError(d.e.t, err)
	return res
}

func (d *doomed) result(body worker.TaskResultCreate) int {
	d.e.t.Helper()
	body.LeaseId, body.Generation = d.lease.Id, d.lease.Generation
	res, err := d.api.CreateTaskResultWithResponse(d.e.t.Context(), d.lease.TaskId, nil, body)
	require.NoError(d.e.t, err)
	return res.StatusCode()
}

// expire ends the lease as the dispatcher would, and skips the safety delay.
func (d *doomed) expire() {
	d.e.exec(`UPDATE ledger.tasks SET lease_expires_at = now() - interval '1 second' WHERE id = 'task_1'`)
	d.e.exec(`SELECT ledger.expire_leases()`)
	d.e.exec(`UPDATE ledger.tasks SET available_at = now() WHERE id = 'task_1'`)
}

func (e *env) eventually(want string) {
	e.t.Helper()
	require.Eventually(e.t, func() bool { return e.operation() == want }, 20*time.Second, 50*time.Millisecond, "operation never became %s", want)
}

func TestRunSucceeds(t *testing.T) {
	t.Parallel()
	e, p := newEnv(t), &provider{runs: map[string]int{}}
	e.queueRun()
	e.startWorker(p)
	e.eventually("SUCCEEDED")
	assert.Equal(t, 1, p.started())
	assert.Equal(t, "build/corr_1", e.text(`SELECT native_id FROM inventory.pipeline_runs WHERE id = 'run_1'`))
	assert.Equal(t, "MATCHED", e.text(`SELECT revision_match FROM inventory.pipeline_runs WHERE id = 'run_1'`))
	assert.Equal(t, "https://east.example/1", e.text(`SELECT native_url FROM inventory.pipeline_runs WHERE id = 'run_1'`))
}

// The exit test of milestone 1: stop a worker at each crash boundary. Every case
// must end with exactly one provider run and a successful operation.
func TestWorkerCrashNeverDuplicatesOrLosesARun(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		submit     bool // The submission was committed.
		called     bool // The provider started the run.
		afterCrash string
	}{
		{"before the submission", false, false, "QUEUED"},
		{"after the submission, before the call", true, false, "RECONCILING"},
		{"after the provider replied, before the result", true, true, "RECONCILING"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e, p := newEnv(t), &provider{runs: map[string]int{}}
			e.queueRun()
			d := e.leaseAndDie("w0")
			if tc.submit {
				require.Equal(t, http.StatusCreated, d.submit().StatusCode())
			}
			if tc.called {
				p.runs["corr_1"] = 1
			}
			d.expire()
			require.Equal(t, tc.afterCrash, e.operation())

			e.startWorker(p)
			e.eventually("SUCCEEDED")
			assert.Equal(t, 1, p.started(), "the provider must see exactly one run")

			// The dead worker wakes up. Its generation is over.
			assert.Equal(t, http.StatusConflict, d.result(worker.TaskResultCreate{Outcome: worker.TaskResultCreateOutcomeAMBIGUOUS}))
			assert.Equal(t, "SUCCEEDED", e.operation())
		})
	}
}

func TestLostResponseIsReconciled(t *testing.T) {
	t.Parallel()
	e, p := newEnv(t), &provider{runs: map[string]int{}, fail: errors.New("connection reset")}
	e.queueRun()
	e.startWorker(p)
	e.eventually("RECONCILING")
	e.exec(`UPDATE ledger.tasks SET available_at = now() WHERE id = 'task_1'`)
	e.eventually("SUCCEEDED")
	assert.Equal(t, 1, p.started())
}

func TestFailedLookupCannotCloseAnOperation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.queueRun()
	d := e.leaseAndDie("w0")
	d.submit()
	d.expire()
	d = e.leaseAndDie("w0")
	require.Equal(t, "RECONCILE", d.lease.Phase)
	body := worker.TaskResultCreate{Outcome: worker.TaskResultCreateOutcomeFAILED}
	body.Error = &struct {
		Code              worker.TaskResultCreateErrorCode `json:"code"`
		RetryAfterSeconds *int32                           `json:"retry_after_seconds,omitempty"`
	}{Code: worker.TaskResultCreateErrorCodeCREDENTIALREJECTED}
	assert.Equal(t, http.StatusUnprocessableEntity, d.result(body))
	assert.Equal(t, "RECONCILING", e.operation())
}

func TestAuthorityIsCheckedAgainAtSubmission(t *testing.T) {
	t.Parallel()
	for name, revoke := range map[string]string{
		"role removed":       `DELETE FROM access.role_assignments WHERE id = 'asg_run'`,
		"principal disabled": `UPDATE core.principals SET state = 'DISABLED' WHERE id = 'ana'`,
		"guardrail added": `INSERT INTO access.guardrails (display_name, permissions, scope, deny_when, reason)
			VALUES ('freeze', '{ci.pipeline-runs.create}', '{}', '{}', 'freeze')`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, p := newEnv(t), &provider{runs: map[string]int{}}
			e.queueRun()
			e.exec(revoke)
			e.startWorker(p)
			e.eventually("PAUSED")
			assert.Zero(t, p.started(), "the provider must not be called")
		})
	}
}

func TestSubmissionIsIdempotent(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.queueRun()
	d := e.leaseAndDie("w0")
	first := d.submit()
	require.NotNil(t, first.JSON201, string(first.Body))
	e.exec(`DELETE FROM access.role_assignments WHERE id = 'asg_run'`)
	again := d.submit()
	require.NotNil(t, again.JSON201, string(again.Body))
	assert.Equal(t, first.JSON201.Id, again.JSON201.Id)
}

func TestWorkersAreConfined(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.queueRun()

	c := e.client("w0", "z1")
	assert.Equal(t, http.StatusForbidden, e.session(c, "z1", "east", "west").StatusCode(), "an instance in another zone")
	assert.Equal(t, http.StatusForbidden, e.session(c, "z2", "west").StatusCode(), "a zone that the token does not name")

	d := e.leaseAndDie("w0")
	thief := &doomed{e: e, api: e.client("w9", "z1"), lease: d.lease}
	assert.Equal(t, http.StatusNotFound, thief.submit().StatusCode(), "a lease that belongs to another worker")
	assert.Equal(t, "RUNNING", e.operation())

	// A worker token does not carry the vault's scope.
	res, err := c.VerifyLeaseWithResponse(t.Context(), nil, worker.LeaseVerificationCreate{LeaseId: d.lease.Id, TaskId: "task_1", Generation: 1, InstanceId: "east"})
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, res.StatusCode())
}

func TestLeaseVerificationAndRenewal(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.queueRun()
	d := e.leaseAndDie("w0")
	token := e.token("worker", "vault", claims{"worker_zone": "z1", "scope": "vault"})
	vault, err := worker.NewClientWithResponses(e.worker.URL, worker.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+token)
		return nil
	}))
	require.NoError(t, err)
	verify := func() *worker.LeaseVerification {
		res, err := vault.VerifyLeaseWithResponse(t.Context(), nil, worker.LeaseVerificationCreate{LeaseId: d.lease.Id, TaskId: "task_1", Generation: d.lease.Generation, InstanceId: "east"})
		require.NoError(t, err)
		require.NotNil(t, res.JSON200, string(res.Body))
		return res.JSON200
	}
	v := verify()
	require.True(t, v.Active)
	assert.Equal(t, "v2", *v.VaultRef, "SERVICE writes use the executor credential")

	renew := func(tag string) *worker.RenewTaskLeaseResponse {
		res, err := d.api.RenewTaskLeaseWithApplicationMergePatchPlusJSONBodyWithResponse(t.Context(), d.lease.Id, &worker.RenewTaskLeaseParams{IfMatch: tag}, worker.TaskLeasePatch{Generation: d.lease.Generation, ExtendSeconds: 120})
		require.NoError(t, err)
		return res
	}
	assert.Equal(t, http.StatusPreconditionFailed, renew(`"1"`).StatusCode())
	renewed := renew(`"` + d.lease.Revision + `"`)
	require.NotNil(t, renewed.JSON200, string(renewed.Body))
	assert.True(t, renewed.JSON200.LeaseExpiresAt.After(d.lease.LeaseExpiresAt))

	e.exec(`UPDATE core.principals SET state = 'DISABLED' WHERE id = 'ana'`)
	v = verify()
	assert.False(t, v.Active)
	assert.Nil(t, v.VaultRef)
}
