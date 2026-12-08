package circuitbreaker_test

import (
	"strings"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/circuitbreaker"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

func TestBreaker_MaxCallsAndLoop(t *testing.T) {
	g := circuitbreaker.New(3, 2, 128)
	if g.Category() != registry.CategorySecurity || g.Criticality() != registry.FailClosed {
		t.Fatal("circuitbreaker must declare CategorySecurity + FailClosed")
	}

	// Duplicate call allowed up to maxDuplicate (2), 3rd blocked
	if res := g.CheckCall("s1", "t1", "search_docs", []byte(`{"q":"a"}`)); !res.Allowed {
		t.Fatalf("call 1 should be allowed: %+v", res)
	}
	if res := g.CheckCall("s1", "t1", "search_docs", []byte(`{"q":"a"}`)); !res.Allowed {
		t.Fatalf("call 2 should be allowed: %+v", res)
	}
	if res := g.CheckCall("s1", "t1", "search_docs", []byte(`{"q":"a"}`)); res.Allowed || res.RuleID != "C8-DUPLICATE-LOOP" {
		t.Fatalf("call 3 should be blocked as loop, got %+v", res)
	}

	// Distinct calls still hit maxCallsPerTurn (3)
	if res := g.CheckCall("s1", "t1", "search_docs", []byte(`{"q":"b"}`)); !res.Allowed {
		t.Fatalf("distinct call 3 should be allowed: %+v", res)
	}
	if res := g.CheckCall("s1", "t1", "search_docs", []byte(`{"q":"c"}`)); res.Allowed || res.RuleID != "C8-MAX-CALLS-EXCEEDED" {
		t.Fatalf("4th call should hit max calls per turn, got %+v", res)
	}

	// Output payload shaping cap
	big := strings.Repeat("x", 300)
	shaped, truncated := g.ShapeToolOutput(big)
	if !truncated || len(shaped) > 128+len("\n...[TRUNCATED]") {
		t.Fatalf("expected truncated output, got truncated=%v len=%d", truncated, len(shaped))
	}

	// JSON field stripping (BE-SHAPE)
	shapedJSON, stripped, err := g.StripFields([]byte(`{"summary":"ok","raw_blob":"huge","debug_trace":"internal"}`), []string{"raw_blob", "debug_trace"})
	if err != nil || !stripped || strings.Contains(string(shapedJSON), "raw_blob") || !strings.Contains(string(shapedJSON), "summary") {
		t.Fatalf("expected field stripping to drop blocked fields, got %s stripped=%v err=%v", shapedJSON, stripped, err)
	}
}

func TestBreaker_ResetNewTurn(t *testing.T) {
	g := circuitbreaker.New(2, 1, 1024)
	_ = g.CheckCall("s1", "turn-1", "search_docs", []byte(`{"q":"a"}`))
	if res := g.CheckCall("s1", "turn-2", "search_docs", []byte(`{"q":"a"}`)); !res.Allowed {
		t.Fatalf("new turn should have fresh counter, got %+v", res)
	}
}

func TestBreaker_Adaptive(t *testing.T) {
	g := circuitbreaker.New(5, 1, 1024)
	if res := g.CheckCall("s1", "t1", "search_docs", []byte(`{"q":"a"}`)); !res.Allowed {
		t.Fatal("first call should pass")
	}
	// Whitespace/key-order variation in JSON args must still count as duplicate
	if res := g.CheckCall("s1", "t1", "search_docs", []byte(`{  "q" :  "a"  }`)); res.Allowed || res.RuleID != "C8-DUPLICATE-LOOP" {
		t.Fatalf("adaptive whitespace variation bypassed duplicate loop detector: %+v", res)
	}
}

func BenchmarkBreaker_CheckCall(b *testing.B) {
	g := circuitbreaker.New(1000000, 1000000, 32768)
	args := []byte(`{"q":"status"}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = g.CheckCall("s1", "t1", "search_docs", args)
	}
}
