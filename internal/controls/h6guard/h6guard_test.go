package h6guard_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/allowlist"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/arginject"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/canaryrisk"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/circuitbreaker"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/h6guard"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/lookalike"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/sanitizer"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/secretflow"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/ssrf"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/writegate"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

func TestH6_RegistryNoSecurityFailOpen(t *testing.T) {
	r := registry.New()
	al, _ := allowlist.New([]string{"search_docs"}, []allowlist.ToolDef{{Name: "search_docs", Description: "d", SchemaJSON: "{}"}})
	sf := secretflow.New([]byte("0123456789abcdef0123456789abcdef"), secretflow.Config{})
	controls := []registry.Control{
		al,
		lookalike.New([]string{"search_docs"}, 2),
		arginject.New(16, 262144, 3),
		ssrf.New(ssrf.Config{AllowedPorts: []int{443}}, nil),
		sf,
		writegate.New(nil, nil),
		sanitizer.New(0.65, sf),
		circuitbreaker.New(6, 2, 32768),
		canaryrisk.New(5),
	}
	for _, c := range controls {
		if err := r.Register(c); err != nil {
			t.Fatalf("failed registering security control %s: %v", c.ID(), err)
		}
		if c.Category() != registry.CategorySecurity || c.Criticality() != registry.FailClosed {
			t.Fatalf("security control %s must be CategorySecurity + FailClosed", c.ID())
		}
	}
}

func TestH6_ForcedTimeoutBlocks(t *testing.T) {
	r := registry.New()
	runner := h6guard.New(r, 2*time.Millisecond, 262144, 10)

	// Security check that sleeps past 2ms budget MUST block fail-closed
	res := runner.RunSecurity(context.Background(), "slow_sec", func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if res.Allowed || res.RuleID != "H6-BUDGET-EXCEEDED" {
		t.Fatalf("expected forced security timeout to BLOCK fail-closed, got %+v", res)
	}

	// Telemetry check that exceeds 5ms bounded fail-open trips degraded alert without blocking request
	ok := runner.RunTelemetry(context.Background(), "telemetry_exporter", 5*time.Millisecond, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !ok {
		t.Fatal("telemetry guard should fail-open (returning true to allow request) while recording degraded alert")
	}
	if len(r.DegradedAlerts()) == 0 {
		t.Fatal("expected persistent degraded-mode alert after telemetry timeout")
	}
}

func TestH6_ReDoSAndZipBomb(t *testing.T) {
	r := registry.New()
	runner := h6guard.New(r, 10*time.Millisecond, 65536, 10)

	// Pre-parse oversize rejection
	oversize := make([]byte, 70000)
	if res := runner.CheckPreParseBytes(oversize); res.Allowed || res.RuleID != "H6-OVERSIZE-PREPARSE" {
		t.Fatalf("expected pre-parse oversize block, got %+v", res)
	}

	// Zip-bomb expansion ratio check
	if err := runner.CheckExpansion(100, 1500); err == nil {
		t.Fatal("expected expansion ratio 15 > 10 to fail")
	}

	// ReDoS-style pathological corpus stays strictly linear-time under arginject + secretflow
	ai := arginject.New(16, 262144, 3)
	sf := secretflow.New([]byte("0123456789abcdef0123456789abcdef"), secretflow.Config{})
	pathological := `{"q":"` + strings.Repeat("a(", 4000) + strings.Repeat("/*", 2000) + strings.Repeat("%25", 1000) + `"}`
	start := time.Now()
	_ = ai.ScanJSON([]byte(pathological), nil)
	_ = sf.ScanAndRedact("redos-sess", pathological)
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("pathological corpus took too long: %v (non-linear?)", elapsed)
	}
}

func TestH6_FloodNoBypass(t *testing.T) {
	r := registry.New()
	runner := h6guard.New(r, 5*time.Millisecond, 4096, 10)
	ai := arginject.New(16, 4096, 3)

	var wg sync.WaitGroup
	bypasses := make(chan string, 100)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := []byte(`{"q":"hello; cat /etc/passwd"}`)
			if idx%2 == 0 {
				payload = make([]byte, 5000) // oversize
			}
			pre := runner.CheckPreParseBytes(payload)
			if !pre.Allowed {
				return
			}
			if scan := ai.ScanJSON(payload, nil); scan.Allowed {
				bypasses <- "attack payload allowed during flood"
			}
		}(i)
	}
	wg.Wait()
	close(bypasses)
	for b := range bypasses {
		t.Fatal(b)
	}
}
