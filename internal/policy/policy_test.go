package policy_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
)

func TestPolicy_LoadValidateAndRejectsSecurityFailOpen(t *testing.T) {
	p, err := policy.LoadFile(filepath.Join("..", "..", "policy", "default.yaml"))
	if err != nil {
		t.Fatalf("LoadFile default.yaml failed: %v", err)
	}
	if p.Mode != policy.ModeEnforce {
		t.Fatalf("expected ModeEnforce, got %s", p.Mode)
	}

	// Attempt to mutate a security control to BOUNDED_FAIL_OPEN must fail validation.
	badYAML := `
version: "1.0"
policy_id: "bad"
mode: "ENFORCE"
budgets:
  max_request_bytes: 1024
  max_json_depth: 8
  max_decode_depth: 2
  max_decode_expansion_ratio: 5
  hot_path_budget_ms: 5
stream:
  sliding_window_chars: 64
  max_tool_call_bytes: 1024
  max_parallel_tool_calls: 2
  max_total_tool_buffer_bytes: 2048
  tool_buffer_idle_timeout_ms: 1000
  exfil_hold_max_chars: 256
controls:
  allowlist:
    criticality: BOUNDED_FAIL_OPEN
    allowed_tools: ["search_docs"]
`
	tmp := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(tmp, []byte(badYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.LoadFile(tmp); err == nil {
		t.Fatal("expected validation failure when security control criticality is BOUNDED_FAIL_OPEN")
	}
}

func TestPolicy_AtomicHotReload(t *testing.T) {
	p1, err := policy.LoadFile(filepath.Join("..", "..", "policy", "default.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	store := policy.NewStore(p1)
	if store.Get().PolicyID != "default-strict" {
		t.Fatalf("unexpected initial policy id: %s", store.Get().PolicyID)
	}
	p2 := *p1
	p2.PolicyID = "reloaded-v2"
	if err := store.Swap(&p2); err != nil {
		t.Fatalf("Swap failed: %v", err)
	}
	if store.Get().PolicyID != "reloaded-v2" {
		t.Fatalf("expected reloaded-v2, got %s", store.Get().PolicyID)
	}
}
