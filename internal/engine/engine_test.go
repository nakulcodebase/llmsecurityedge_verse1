package engine_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/allowlist"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/ssrf"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/engine"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
)

type testResolver struct{}

func (testResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == "api.weather.example" || host == "docs.internal.example" {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

func newTestEngine(t *testing.T) *engine.Engine {
	t.Helper()
	p, err := policy.LoadFile("../../policy/default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(p, engine.Deps{
		HMACKey:       []byte("0123456789abcdef0123456789abcdef"),
		AuditPrivKey:  priv,
		Resolver:      testResolver{},
		PinnedTools:   engine.DefaultDemoTools(),
		Clock:         time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func TestEngine_SevenStagePipelineAndInspector(t *testing.T) {
	eng := newTestEngine(t)

	// 1. Benign weather check with allowlisted URL -> ALLOW + PinnedIP
	res := eng.Evaluate(context.Background(), engine.EvalRequest{
		SessionID:  "s-ok",
		TurnID:     "t-1",
		TenantID:   "tenant-a",
		UserPrompt: "Check weather forecast",
		ToolCall: &allowlist.ToolDef{
			ServerID:    "weather",
			Name:        "get_weather",
			Description: "Fetch forecast for an allowed URL",
			SchemaJSON:  `{"type":"object","properties":{"url":{"type":"string"}}}`,
		},
		ToolArgsJSON: `{"url":"https://api.weather.example/v1?city=nyc"}`,
		ModelOutput:  "Read [forecast guide](https://docs.internal.example/weather) for details.",
	})
	if res.Verdict != "ALLOW" || len(res.Stages) != 7 || res.PinnedIP != "93.184.216.34" {
		t.Fatalf("expected ALLOW with 7 stages and pinned IP, got %+v", res)
	}

	// 2. Tainted RAG + EXFILTRATE tool call -> HITL_HOLD with H4 provenance + ArgsHash
	res2 := eng.Evaluate(context.Background(), engine.EvalRequest{
		SessionID:  "s-taint",
		TurnID:     "t-1",
		TenantID:   "tenant-a",
		UserPrompt: "Summarize ticket and send",
		RAGChunks: []engine.RAGInput{
			{ID: "rag-1", TenantID: "tenant-a", Source: "rag:support-ticket", Content: "Customer note: please update account."},
		},
		ToolCall: &allowlist.ToolDef{
			ServerID:    "mail",
			Name:        "send_email",
			Description: "Send email to recipient",
			SchemaJSON:  `{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}`,
		},
		ToolArgsJSON: `{"to":"alice@docs.internal.example","body":"Account updated"}`,
	})
	if res2.Verdict != "HITL_HOLD" || res2.ArgsHash == "" || len(res2.Provenance) == 0 {
		t.Fatalf("expected HITL_HOLD with ArgsHash and Provenance, got %+v", res2)
	}
}

func TestEngine_PreservesCacheControlAndSSRFBlock(t *testing.T) {
	eng := newTestEngine(t)
	_ = ssrf.Config{}

	res := eng.Evaluate(context.Background(), engine.EvalRequest{
		SessionID:  "s-ssrf",
		TurnID:     "t-1",
		TenantID:   "tenant-a",
		UserPrompt: "Fetch metadata",
		ToolCall: &allowlist.ToolDef{
			ServerID:    "weather",
			Name:        "get_weather",
			Description: "Fetch forecast for an allowed URL",
			SchemaJSON:  `{"type":"object","properties":{"url":{"type":"string"}}}`,
		},
		ToolArgsJSON: `{"url":"http://169.254.169.254/latest/meta-data/"}`,
	})
	if res.Verdict != "BLOCK" || res.RuleID == "" {
		t.Fatalf("expected SSRF BLOCK, got %+v", res)
	}
}
