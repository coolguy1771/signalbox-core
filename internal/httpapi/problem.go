// Package httpapi holds the HTTP behavior that all three APIs share.
package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

// Problem is an error that is safe to show to a caller (RFC 9457).
type Problem struct {
	Status     int
	Code       string // Stable and machine-readable.
	Detail     string // Optional. Must not contain internal or upstream text.
	RetryAfter time.Duration
	Cause      error // Logged, never sent.
}

// Error implements error.
func (p *Problem) Error() string {
	if p.Cause != nil {
		return fmt.Sprintf("%d %s: %v", p.Status, p.Code, p.Cause)
	}
	return fmt.Sprintf("%d %s", p.Status, p.Code)
}

// Unwrap returns the cause.
func (p *Problem) Unwrap() error { return p.Cause }

// NotFound answers for an object that is absent or hidden. Both look the same.
func NotFound() *Problem { return &Problem{Status: http.StatusNotFound, Code: "NOT_FOUND"} }

// Forbidden answers for a denied action.
func Forbidden(code string) *Problem { return &Problem{Status: http.StatusForbidden, Code: code} }

// WriteError answers with a problem. An error that is not a Problem becomes a 500
// without detail, and its text goes to the log only.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	var p *Problem
	if !errors.As(err, &p) {
		p = &Problem{Status: http.StatusInternalServerError, Code: "INTERNAL", Cause: err}
	}
	level := slog.LevelInfo
	if p.Status >= 500 {
		level = slog.LevelError
	}
	slog.Log(r.Context(), level, "request failed", "status", p.Status, "code", p.Code, "error", p.Cause)

	if p.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(p.RetryAfter.Seconds()))))
	}
	if p.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(struct {
		Type      string `json:"type"`
		Title     string `json:"title"`
		Status    int    `json:"status"`
		Code      string `json:"code"`
		Detail    string `json:"detail,omitempty"`
		RequestID string `json:"request_id"`
	}{"about:blank", http.StatusText(p.Status), p.Status, p.Code, p.Detail, RequestID(r.Context())})
}
