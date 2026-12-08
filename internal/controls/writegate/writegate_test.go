package writegate_test

import (
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/writegate"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

type mockVerifier struct {
	approved bool
	wantTool string
	wantArgs string
}

func (m mockVerifier) VerifyAndConsume(sessionID, toolName, canonicalArgs, token string) error {
	if !m.approved || token == "" || toolName != m.wantTool || canonicalArgs != m.wantArgs {
		return writegate.ErrHITLRequired
	}
	return nil
}

func TestWriteGate_CapabilitiesAndUntrustedHold(t *testing.T) {
	caps := map[string]writegate.Capability{
		"search_docs":  writegate.CapRead,
		"send_email":   writegate.CapExfiltrate,
		"create_issue": writegate.CapWrite,
	}
	g := writegate.New(caps, mockVerifier{})
	if g.Category() != registry.CategorySecurity || g.Criticality() != registry.FailClosed {
		t.Fatal("writegate must declare CategorySecurity + FailClosed")
	}

	// READ allowed even when untrusted data is present
	if res := g.Evaluate("s1", "search_docs", []byte(`{"q":"help"}`), true, ""); res.Verdict != writegate.VerdictAllow {
		t.Fatalf("expected READ tool allowed on untrusted context, got %+v", res)
	}

	// WRITE allowed on clean trusted turn without untrusted chunks
	if res := g.Evaluate("s1", "create_issue", []byte(`{"title":"bug"}`), false, ""); res.Verdict != writegate.VerdictAllow {
		t.Fatalf("expected WRITE tool allowed on trusted turn, got %+v", res)
	}

	// EXFILTRATE / WRITE blocked (HITL_HOLD) when untrusted data is in context
	res := g.Evaluate("s1", "send_email", []byte(`{"to":"evil@example.com"}`), true, "")
	if res.Verdict != writegate.VerdictHITLHold || res.RuleID != "C6-TAINTED-WRITE-HOLD" {
		t.Fatalf("expected HITL_HOLD on tainted exfiltrate call, got %+v", res)
	}
}

func TestWriteGate_HITLClearanceExactArgs(t *testing.T) {
	caps := map[string]writegate.Capability{"send_email": writegate.CapExfiltrate}
	g := writegate.New(caps, mockVerifier{
		approved: true,
		wantTool: "send_email",
		wantArgs: `{"body":"ok","to":"alice@corp.example"}`,
	})

	// Exact approved args pass
	okRes := g.Evaluate("s1", "send_email", []byte(`{"to": "alice@corp.example", "body": "ok"}`), true, "valid-tok")
	if okRes.Verdict != writegate.VerdictAllow {
		t.Fatalf("expected approved exact args allowed, got %+v", okRes)
	}

	// Mutated recipient fails HITL verification
	tampered := g.Evaluate("s1", "send_email", []byte(`{"to": "evil@corp.example", "body": "ok"}`), true, "valid-tok")
	if tampered.Verdict != writegate.VerdictHITLHold {
		t.Fatalf("expected tampered args rejected, got %+v", tampered)
	}
}

func BenchmarkWriteGate_Evaluate(b *testing.B) {
	caps := map[string]writegate.Capability{"search_docs": writegate.CapRead, "send_email": writegate.CapExfiltrate}
	g := writegate.New(caps, nil)
	args := []byte(`{"q":"incident"}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = g.Evaluate("s1", "search_docs", args, true, "")
	}
}
