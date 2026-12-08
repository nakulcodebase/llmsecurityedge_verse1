// Package h6guard enforces H6 fail-closed execution budgets, pre-parse payload limits,
// expansion-ratio caps, and bounded fail-open telemetry wrappers.
package h6guard

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// Result captures H6 guard execution outcome.
type Result struct {
	Allowed bool   `json:"allowed"`
	RuleID  string `json:"rule_id"`
	Reason  string `json:"reason,omitempty"`
}

// Runner enforces per-request security CPU/time budgets and pre-parse resource caps.
type Runner struct {
	reg               *registry.Registry
	budget            time.Duration
	maxRequestBytes   int
	maxExpansionRatio int

	rlMu      sync.Mutex
	rlWindow  time.Time
	rlCount   int
	rlFloorPS int
}

// New constructs an H6 Runner.
func New(reg *registry.Registry, budget time.Duration, maxRequestBytes, maxExpansionRatio int) *Runner {
	if budget <= 0 {
		budget = 5 * time.Millisecond
	}
	if maxRequestBytes <= 0 {
		maxRequestBytes = 262144
	}
	if maxExpansionRatio <= 0 {
		maxExpansionRatio = 10
	}
	return &Runner{
		reg:               reg,
		budget:            budget,
		maxRequestBytes:   maxRequestBytes,
		maxExpansionRatio: maxExpansionRatio,
		rlWindow:          time.Now(),
		rlFloorPS:         100,
	}
}

// CheckPreParseBytes rejects oversized raw request payloads before JSON parsing.
func (r *Runner) CheckPreParseBytes(raw []byte) Result {
	if len(raw) > r.maxRequestBytes {
		return Result{
			Allowed: false,
			RuleID:  "H6-OVERSIZE-PREPARSE",
			Reason:  fmt.Sprintf("payload %d bytes exceeds pre-parse limit %d", len(raw), r.maxRequestBytes),
		}
	}
	return Result{Allowed: true, RuleID: "H6-PREPARSE-OK"}
}

// CheckExpansion blocks zip-bomb style decoding expansion exceeding maxExpansionRatio.
func (r *Runner) CheckExpansion(rawLen, decodedLen int) error {
	if rawLen <= 0 {
		return nil
	}
	if decodedLen > rawLen*r.maxExpansionRatio {
		return fmt.Errorf("h6: expansion ratio %d/%d exceeds cap %d", decodedLen, rawLen, r.maxExpansionRatio)
	}
	return nil
}

// RunSecurity executes a security-critical function under a hard deadline.
// Exceeding the budget, returning an error, or panicking ALWAYS fails closed (BLOCK).
func (r *Runner) RunSecurity(parent context.Context, controlID string, fn func(context.Context) error) (res Result) {
	ctx, cancel := context.WithTimeout(parent, r.budget)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				done <- fmt.Errorf("panic in security control %s: %v", controlID, rec)
			}
		}()
		done <- fn(ctx)
	}()

	select {
	case err := <-done:
		if err != nil {
			if errors.Is(err, context.DeadlineExceeded) {
				return Result{Allowed: false, RuleID: "H6-BUDGET-EXCEEDED", Reason: err.Error()}
			}
			return Result{Allowed: false, RuleID: "H6-SECURITY-FAIL-CLOSED", Reason: err.Error()}
		}
		return Result{Allowed: true, RuleID: "H6-ALLOW"}
	case <-ctx.Done():
		return Result{Allowed: false, RuleID: "H6-BUDGET-EXCEEDED", Reason: "security control exceeded per-request budget"}
	}
}

// RunTelemetry executes a non-security telemetry/cache guard with a 5-10ms timeout,
// local in-memory rate-limit floor, and persistent degraded-mode alert on failure.
func (r *Runner) RunTelemetry(parent context.Context, controlID string, timeout time.Duration, fn func(context.Context) error) bool {
	if timeout <= 0 || timeout > 10*time.Millisecond {
		timeout = 8 * time.Millisecond
	}
	if !r.allowLocalFloor() {
		if r.reg != nil {
			r.reg.TripDegraded(controlID, "local rate-limit floor tripped")
		}
		return true
	}

	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				done <- fmt.Errorf("telemetry panic: %v", rec)
			}
		}()
		done <- fn(ctx)
	}()

	select {
	case err := <-done:
		if err != nil && r.reg != nil {
			r.reg.TripDegraded(controlID, err.Error())
		}
		return true
	case <-ctx.Done():
		if r.reg != nil {
			r.reg.TripDegraded(controlID, "bounded fail-open timeout")
		}
		return true
	}
}

func (r *Runner) allowLocalFloor() bool {
	r.rlMu.Lock()
	defer r.rlMu.Unlock()
	now := time.Now()
	if now.Sub(r.rlWindow) >= time.Second {
		r.rlWindow = now
		r.rlCount = 0
	}
	r.rlCount++
	return r.rlCount <= r.rlFloorPS
}
