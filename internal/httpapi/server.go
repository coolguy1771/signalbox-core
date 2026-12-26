package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	nethttpmiddleware "github.com/oapi-codegen/nethttp-middleware"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/coolguy1771/signalbox-core/internal/auth"
)

// maxBody bounds request bodies. Catalog snapshots and observation batches are the
// largest documents in the contract.
const maxBody = 4 << 20

// Options configures one API.
type Options struct {
	Name          string
	Spec          *openapi3.T
	Authenticator auth.Authenticator
	RatePerSecond float64
	Burst         int
}

// Wrap adds the shared behavior to a generated handler. Each request is identified,
// authenticated, rate limited and validated against the specification, in that
// order, before the handler sees it.
func Wrap(o Options, api http.Handler) http.Handler {
	validate := nethttpmiddleware.OapiRequestValidatorWithOptions(o.Spec, &nethttpmiddleware.Options{
		DoNotValidateServers: true, // The Host header is not part of the contract.
		ErrorHandlerWithOpts: func(_ context.Context, err error, w http.ResponseWriter, r *http.Request, opts nethttpmiddleware.ErrorHandlerOpts) {
			WriteError(w, r, validationProblem(err, opts.StatusCode))
		},
		Options: openapi3filter.Options{
			// Scopes come from the specification, so a new operation cannot omit them.
			AuthenticationFunc: func(ctx context.Context, in *openapi3filter.AuthenticationInput) error {
				if id := auth.From(ctx); id == nil || !id.HasScopes(in.Scopes) {
					return Forbidden("INSUFFICIENT_SCOPE")
				}
				return nil
			},
		},
	})

	h := api
	for _, m := range slices.Backward([]middleware{
		identify, logRequests, secureHeaders, recoverPanics, limitBody(maxBody),
		authenticate(o.Authenticator), newLimiter(o.RatePerSecond, o.Burst).middleware, validate,
	}) {
		h = m(h)
	}
	return otelhttp.NewHandler(h, o.Name)
}

func validationProblem(err error, status int) *Problem {
	var p *Problem
	if errors.As(err, &p) {
		return p
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return &Problem{Status: http.StatusRequestEntityTooLarge, Code: "BODY_TOO_LARGE"}
	}
	var in *openapi3filter.RequestError
	if errors.As(err, &in) {
		if in.Parameter != nil {
			if in.Parameter.Name == "If-Match" && errors.Is(err, openapi3filter.ErrInvalidRequired) {
				return &Problem{Status: http.StatusPreconditionRequired, Code: "IF_MATCH_REQUIRED"}
			}
			return &Problem{Status: http.StatusBadRequest, Code: "INVALID_PARAMETER", Detail: "Parameter " + in.Parameter.Name + " is not valid.", Cause: err}
		}
		if strings.Contains(in.Reason, "Content-Type") {
			return &Problem{Status: http.StatusUnsupportedMediaType, Code: "UNSUPPORTED_MEDIA_TYPE", Cause: err}
		}
		// The library's message repeats the rejected value, so only the place is sent.
		detail := "The request body is not valid."
		var schema *openapi3.SchemaError
		if errors.As(err, &schema) && len(schema.JSONPointer()) > 0 {
			detail = "The request body is not valid at /" + strings.Join(schema.JSONPointer(), "/") + "."
		}
		return &Problem{Status: http.StatusBadRequest, Code: "INVALID_BODY", Detail: detail, Cause: err}
	}
	switch status {
	case http.StatusNotFound:
		return NotFound()
	case http.StatusMethodNotAllowed:
		return &Problem{Status: status, Code: "METHOD_NOT_ALLOWED"}
	default:
		return &Problem{Status: http.StatusBadRequest, Code: "INVALID_REQUEST", Cause: err}
	}
}

// Operation is what the specification says about one operation.
type Operation struct{ Permission, Authority string }

// Operations reads the permission extensions of a specification, by operation ID
// in the form that generated Go code uses.
func Operations(spec *openapi3.T) map[string]Operation {
	ops := map[string]Operation{}
	for _, item := range spec.Paths.Map() {
		for _, op := range item.Operations() {
			var o Operation
			o.Permission, _ = op.Extensions["x-required-permission"].(string)
			o.Authority, _ = op.Extensions["x-authority"].(string)
			ops[strings.ToUpper(op.OperationID[:1])+op.OperationID[1:]] = o
		}
	}
	return ops
}

// NameSpan names the server span after the operation.
func NameSpan(ctx context.Context, operationID string) {
	trace.SpanFromContext(ctx).SetName(operationID)
	if labels, ok := otelhttp.LabelerFromContext(ctx); ok {
		labels.Add(attribute.String("signalbox.operation", operationID))
	}
}

// HandleError returns a function that turns handler errors into problems.
// notImplemented is the error that a generated stub returns.
func HandleError(notImplemented error) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		if errors.Is(err, notImplemented) {
			err = &Problem{Status: http.StatusNotImplemented, Code: "NOT_IMPLEMENTED"}
		}
		WriteError(w, r, err)
	}
}

// BadRequest answers for a request that generated code could not decode.
func BadRequest(w http.ResponseWriter, r *http.Request, err error) {
	WriteError(w, r, &Problem{Status: http.StatusBadRequest, Code: "INVALID_REQUEST", Cause: err})
}

// ServerConfig sets a listener. Without a certificate it serves plain HTTP, which
// is only acceptable behind a proxy that terminates TLS.
type ServerConfig struct {
	Addr, CertFile, KeyFile string
}

// Serve runs a server until ctx ends, and then drains it.
func Serve(ctx context.Context, cfg ServerConfig, h http.Handler) error {
	srv := &http.Server{
		Addr: cfg.Addr, Handler: h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      45 * time.Second, // Longer than the 30 s lease long poll.
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
	}
	done := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 40*time.Second)
		defer cancel()
		done <- srv.Shutdown(ctx)
	})
	defer stop()

	slog.InfoContext(ctx, "listening", "addr", cfg.Addr, "tls", cfg.CertFile != "")
	var err error
	if cfg.CertFile != "" {
		err = srv.ListenAndServeTLS(cfg.CertFile, cfg.KeyFile)
	} else {
		err = srv.ListenAndServe()
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("listen on %s: %w", cfg.Addr, err)
	}
	return <-done
}
