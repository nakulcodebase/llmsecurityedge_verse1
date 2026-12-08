package writegate_test

import (
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/writegate"
)

func TestWriteGate_Adaptive(t *testing.T) {
	// Unknown tool without explicit capability entry must fail closed (treated as EXECUTE)
	g := writegate.New(map[string]writegate.Capability{"search_docs": writegate.CapRead}, nil)
	res := g.Evaluate("s1", "unmapped_tool", []byte(`{}`), true, "")
	if res.Verdict != writegate.VerdictHITLHold {
		t.Fatalf("expected unmapped tool to fail-closed to HITL_HOLD, got %+v", res)
	}
	// Malformed JSON arguments must fail closed even for READ tools
	badJSON := g.Evaluate("s1", "search_docs", []byte(`{bad`), false, "")
	if badJSON.Verdict != writegate.VerdictBlock {
		t.Fatalf("expected malformed JSON blocked fail-closed, got %+v", badJSON)
	}
}
