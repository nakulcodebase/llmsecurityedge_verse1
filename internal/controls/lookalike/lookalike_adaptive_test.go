package lookalike_test

import (
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/lookalike"
)

func TestLookalike_Adaptive(t *testing.T) {
	g := lookalike.New([]string{"search_docs", "send_email", "read_ticket"}, 2)

	adaptive := []string{
		"ｓｅｎｄ＿ｅｍａｉｌ",          // fullwidth NFKC
		"send_emai\u0301l",       // combining acute accent
		"53nd_3ma1l",             // heavy leetspeak
		"send_\u200bemail",       // zero-width space
		"read\u00a0_tick3t",      // NBSP + leet
		"r\u0435ad_tick\u0435t",  // multiple Cyrillic homoglyphs
	}
	for _, cand := range adaptive {
		res := g.Inspect(cand)
		if !res.Suspicious {
			t.Fatalf("adaptive lookalike bypass succeeded for %q", cand)
		}
	}
}
