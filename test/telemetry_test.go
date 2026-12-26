package test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// Not parallel: it replaces the global tracer provider.
func TestServerSpansAreNamedAfterTheOperation(t *testing.T) {
	spans := tracetest.NewSpanRecorder()
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	e := newEnv(t)
	status, _, _ := e.get(e.consumer.URL+"/pipeline-runs", e.user("ana", "ten_a"))
	require.Equal(t, http.StatusOK, status)
	require.NotNil(t, e.session(e.client("w0", "z1"), "z1", "east").JSON201)

	var names []string
	for _, s := range spans.Ended() {
		names = append(names, s.Name())
	}
	assert.Contains(t, names, "ListPipelineRuns")
	assert.Contains(t, names, "CreateWorkerSession")
}
