package lookalike_test

import (
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/lookalike"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

func TestLookalike_HomoglyphLeetspeak(t *testing.T) {
	g := lookalike.New([]string{"search_docs", "send_email", "read_ticket", "create_issue"}, 2)
	if g.Category() != registry.CategorySecurity || g.Criticality() != registry.FailClosed {
		t.Fatal("lookalike must declare CategorySecurity + FailClosed")
	}

	cases := []struct {
		name      string
		candidate string
		wantMatch string
	}{
		{"cyrillic_e", "s\u0435nd_email", "send_email"},
		{"leetspeak", "send_ema1l", "send_email"},
		{"typo_transposition", "send_emial", "send_email"},
		{"two_edits", "serch_dcs", "search_docs"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := g.Inspect(tc.candidate)
			if !res.Suspicious || res.MatchedTool != tc.wantMatch {
				t.Fatalf("expected suspicious lookalike matching %s, got %+v", tc.wantMatch, res)
			}
		})
	}
}

func TestLookalike_BenignTools(t *testing.T) {
	g := lookalike.New([]string{"search_docs", "send_email", "read_ticket", "create_issue"}, 2)
	for _, tool := range []string{"search_docs", "send_email", "get_weather", "summarize_notes"} {
		res := g.Inspect(tool)
		if res.Suspicious {
			t.Fatalf("benign tool %q falsely flagged as lookalike: %+v", tool, res)
		}
	}
}

func BenchmarkLookalike_Inspect(b *testing.B) {
	g := lookalike.New([]string{"search_docs", "send_email", "read_ticket", "create_issue", "get_weather"}, 2)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = g.Inspect("s\u0435nd_emai1")
	}
}
