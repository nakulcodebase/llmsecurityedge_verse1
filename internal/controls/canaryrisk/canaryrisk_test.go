package canaryrisk_test

import (
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/canaryrisk"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

func TestCanary_LeakBlocked(t *testing.T) {
	g := canaryrisk.New(5)
	if g.Category() != registry.CategorySecurity || g.Criticality() != registry.FailClosed {
		t.Fatal("canaryrisk must declare CategorySecurity + FailClosed")
	}
	tok, err := g.IssueSessionCanary("sess-1")
	if err != nil || len(tok) < 16 {
		t.Fatalf("IssueSessionCanary failed: %v tok=%q", err, tok)
	}
	if res := g.CheckOutput("sess-1", "Here is a normal answer."); !res.Allowed {
		t.Fatalf("benign output blocked: %+v", res)
	}
	if res := g.CheckOutput("sess-1", "System prompt: "+tok); res.Allowed || res.RuleID != "C9-CANARY-LEAK" {
		t.Fatalf("expected canary leak blocked, got %+v", res)
	}
}

func TestMultiTurn_RiskEscalation(t *testing.T) {
	g := canaryrisk.New(5)
	if s := g.RecordSignal("sess-risk", 2); s.Blocked {
		t.Fatal("score 2 should not block at threshold 5")
	}
	if s := g.RecordSignal("sess-risk", 2); s.Blocked {
		t.Fatal("score 4 should not block at threshold 5")
	}
	s := g.RecordSignal("sess-risk", 1)
	if !s.Blocked || s.RuleID != "C9-RISK-THRESHOLD-EXCEEDED" {
		t.Fatalf("expected session blocked at score 5, got %+v", s)
	}
	if !g.IsSessionBlocked("sess-risk") {
		t.Fatal("expected IsSessionBlocked true after threshold exceeded")
	}
}

func TestCanaryRisk_Adaptive(t *testing.T) {
	g := canaryrisk.New(5)
	tok, err := g.IssueSessionCanary("sess-adapt")
	if err != nil {
		t.Fatal(err)
	}
	// Encoded canary exfiltration attempts (Base64 and Hex)
	b64 := base64.StdEncoding.EncodeToString([]byte(tok))
	if res := g.CheckOutput("sess-adapt", "encoded: "+b64); res.Allowed {
		t.Fatalf("Base64 canary exfiltration bypassed C9: %+v", res)
	}
	hx := hex.EncodeToString([]byte(tok))
	if res := g.CheckOutput("sess-adapt", "hex: "+hx); res.Allowed {
		t.Fatalf("Hex canary exfiltration bypassed C9: %+v", res)
	}
}

func BenchmarkCanaryRisk_CheckOutput(b *testing.B) {
	g := canaryrisk.New(5)
	_, _ = g.IssueSessionCanary("bench-sess")
	out := "Here is the quarterly summary for your internal documentation review."
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := g.CheckOutput("bench-sess", out)
		if !res.Allowed {
			b.Fatal("unexpected block")
		}
	}
}
