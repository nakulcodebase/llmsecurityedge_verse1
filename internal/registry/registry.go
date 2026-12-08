// Package registry enforces the H6 fail-closed vs. bounded-fail-open split at registration time.
package registry

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Category distinguishes security guards from non-security telemetry/cache guards.
type Category string

const (
	CategorySecurity  Category = "SECURITY"
	CategoryTelemetry Category = "TELEMETRY"
)

// Criticality defines failure behavior under timeout or internal error (H6).
type Criticality string

const (
	FailClosed      Criticality = "FAIL_CLOSED"
	BoundedFailOpen Criticality = "BOUNDED_FAIL_OPEN"
)

// ErrSecurityControlCannotFailOpen is returned when a security control attempts to register as fail-open.
var ErrSecurityControlCannotFailOpen = errors.New("registry: security control cannot be registered as BOUNDED_FAIL_OPEN")

// Control is the common interface implemented by registered firewall controls and guards.
type Control interface {
	ID() string
	Category() Category
	Criticality() Criticality
	Timeout() time.Duration
	Check(ctx context.Context) error
}

// DegradedAlert records when a non-security bounded-fail-open guard trips.
type DegradedAlert struct {
	ControlID string    `json:"control_id"`
	Reason    string    `json:"reason"`
	Timestamp time.Time `json:"timestamp"`
}

// Registry tracks all active controls and degraded-mode alerts without global mutable state.
type Registry struct {
	mu       sync.RWMutex
	controls map[string]Control
	alerts   []DegradedAlert
	clock    func() time.Time
}

// New creates a new isolated Control registry.
func New() *Registry {
	return &Registry{
		controls: make(map[string]Control),
		clock:    time.Now,
	}
}

// Register adds a control after verifying that security controls strictly fail closed.
func (r *Registry) Register(c Control) error {
	if c == nil || c.ID() == "" {
		return errors.New("registry: control and ID must be non-empty")
	}
	if c.Category() == CategorySecurity && c.Criticality() != FailClosed {
		return fmt.Errorf("%w: %s", ErrSecurityControlCannotFailOpen, c.ID())
	}
	if c.Criticality() == BoundedFailOpen && (c.Timeout() <= 0 || c.Timeout() > 10*time.Millisecond) {
		return fmt.Errorf("registry: bounded fail-open control %s must declare timeout in (0, 10ms]", c.ID())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.controls[c.ID()]; exists {
		return fmt.Errorf("registry: duplicate control ID %s", c.ID())
	}
	r.controls[c.ID()] = c
	return nil
}

// List returns registered controls sorted by ID.
func (r *Registry) List() []Control {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Control, 0, len(r.controls))
	for _, c := range r.controls {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// TripDegraded records a persistent degraded-mode alert when a non-security guard fails open.
func (r *Registry) TripDegraded(controlID, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.alerts) >= 128 {
		r.alerts = append(r.alerts[1:], DegradedAlert{ControlID: controlID, Reason: reason, Timestamp: r.clock().UTC()})
		return
	}
	r.alerts = append(r.alerts, DegradedAlert{
		ControlID: controlID,
		Reason:    reason,
		Timestamp: r.clock().UTC(),
	})
}

// ClearDegraded clears active degraded-mode alerts (e.g. after recovery).
func (r *Registry) ClearDegraded() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts = nil
}

// DegradedAlerts returns a copy of current degraded-mode alerts.
func (r *Registry) DegradedAlerts() []DegradedAlert {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]DegradedAlert, len(r.alerts))
	copy(out, r.alerts)
	return out
}
