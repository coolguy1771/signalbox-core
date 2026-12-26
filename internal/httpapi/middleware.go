package httpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/time/rate"

	"github.com/coolguy1771/signalbox-core/internal/auth"
)

type middleware = func(http.Handler) http.Handler

type requestIDKey struct{}

var flowID = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// RequestID returns the ID of the current request.
func RequestID(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// identify gives each attempt an ID and links the caller's flow ID to the trace.
// A flow ID is untrusted, so one with unexpected characters is dropped.
func identify(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := "req_" + strings.ReplaceAll(uuid.NewString(), "-", "")
		w.Header().Set("Request-Id", id)
		span := trace.SpanFromContext(r.Context())
		span.SetAttributes(attribute.String("signalbox.request.id", id))
		if flow := r.Header.Get("X-Flow-ID"); flowID.MatchString(flow) {
			span.SetAttributes(attribute.String("signalbox.flow.id", flow))
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), requestIDKey{}, id)))
	})
}

// secureHeaders sets the headers that the OWASP REST Security cheat sheet lists
// for an API that never returns HTML.
func secureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { //nolint:contextcheck // The context comes from the request.
			switch v := recover(); v {
			case nil:
			case http.ErrAbortHandler:
				panic(v)
			default:
				slog.ErrorContext(r.Context(), "panic", "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				WriteError(w, r, &Problem{Status: http.StatusInternalServerError, Code: "INTERNAL"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the real writer.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// logRequests writes one line per request. It leaves out the query string, which
// can hold search terms, and every header.
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		slog.InfoContext(r.Context(), "request", "method", r.Method, "path", r.URL.Path, "status", max(rec.status, http.StatusOK),
			"duration_ms", time.Since(started).Milliseconds(), "request_id", RequestID(r.Context()))
	})
}

func limitBody(limit int64) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			next.ServeHTTP(w, r)
		})
	}
}

func authenticate(a auth.Authenticator) middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
			if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
				WriteError(w, r, &Problem{Status: http.StatusUnauthorized, Code: "UNAUTHENTICATED"})
				return
			}
			id, err := a.Authenticate(r.Context(), token)
			if errors.Is(err, auth.ErrUnauthenticated) {
				WriteError(w, r, &Problem{Status: http.StatusUnauthorized, Code: "UNAUTHENTICATED", Cause: err})
				return
			}
			if err != nil {
				WriteError(w, r, &Problem{Status: http.StatusServiceUnavailable, Code: "UNAVAILABLE", RetryAfter: 5 * time.Second, Cause: err})
				return
			}
			next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), id)))
		})
	}
}

// limiter allows each caller a steady rate with a burst. It counts per process, so
// the effective limit grows with the number of replicas.
type limiter struct {
	rate  rate.Limit
	burst int

	mu      sync.Mutex
	callers map[string]*caller
	swept   time.Time
}

type caller struct {
	*rate.Limiter
	seen time.Time
}

const callerIdle = 10 * time.Minute

func newLimiter(perSecond float64, burst int) *limiter {
	return &limiter{rate: rate.Limit(perSecond), burst: burst, callers: map[string]*caller{}, swept: time.Now()}
}

func (l *limiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.swept) > callerIdle {
		for k, c := range l.callers {
			if now.Sub(c.seen) > callerIdle {
				delete(l.callers, k)
			}
		}
		l.swept = now
	}
	c, ok := l.callers[key]
	if !ok {
		c = &caller{Limiter: rate.NewLimiter(l.rate, l.burst)}
		l.callers[key] = c
	}
	c.seen = now
	return c.AllowN(now, 1)
}

func (l *limiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(auth.From(r.Context()).Key(), time.Now()) {
			WriteError(w, r, &Problem{Status: http.StatusTooManyRequests, Code: "THROTTLED", RetryAfter: time.Second})
			return
		}
		next.ServeHTTP(w, r)
	})
}
