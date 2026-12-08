package registry_test

import (
	"context"
	"testing"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

type stubControl struct {
	id   string
	cat  registry.Category
	crit registry.Criticality
}

func (s stubControl) ID() string                      { return s.id }
func (s stubControl) Category() registry.Category     { return s.cat }
func (s stubControl) Criticality() registry.Criticality { return s.crit }
func (s stubControl) Timeout() time.Duration          { return 8 * time.Millisecond }
func (s stubControl) Check(_ context.Context) error   { return nil }

func TestRegistry_RejectsSecurityFailOpen(t *testing.T) {
	r := registry.New()
	err := r.Register(stubControl{
		id:   "ssrf_guard",
		cat:  registry.CategorySecurity,
		crit: registry.BoundedFailOpen,
	})
	if err == nil {
		t.Fatal("expected registry to reject security control marked BoundedFailOpen")
	}
}

func TestRegistry_AllowsTelemetryBoundedFailOpenAndRecordsDegraded(t *testing.T) {
	r := registry.New()
	err := r.Register(stubControl{
		id:   "telemetry_exporter",
		cat:  registry.CategoryTelemetry,
		crit: registry.BoundedFailOpen,
	})
	if err != nil {
		t.Fatalf("unexpected error registering telemetry guard: %v", err)
	}
	r.TripDegraded("telemetry_exporter", "exporter timeout > 8ms")
	alerts := r.DegradedAlerts()
	if len(alerts) != 1 || alerts[0].ControlID != "telemetry_exporter" {
		t.Fatalf("expected 1 degraded alert for telemetry_exporter, got %+v", alerts)
	}
}
