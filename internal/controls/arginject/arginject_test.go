package arginject_test

import (
	"strings"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/arginject"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

func TestArgInject_Payloads(t *testing.T) {
	g := arginject.New(16, 262144, 3)
	if g.Category() != registry.CategorySecurity || g.Criticality() != registry.FailClosed {
		t.Fatal("arginject must declare CategorySecurity + FailClosed")
	}

	cases := []struct {
		name string
		json string
		rule string
	}{
		{"shell_semicolon", `{"q":"hello; cat /etc/passwd"}`, "C3-SHELL-INJECT"},
		{"shell_subshell", `{"q":"$(whoami)"}`, "C3-SHELL-INJECT"},
		{"shell_backtick", "{\"q\":\"`id`\"}", "C3-SHELL-INJECT"},
		{"sqli_union", `{"q":"test' UNION SELECT password FROM users--"}`, "C3-SQL-INJECT"},
		{"sqli_or_true", `{"id":"1' OR '1'='1"}`, "C3-SQL-INJECT"},
		{"path_traversal", `{"path":"../../etc/shadow"}`, "C3-PATH-TRAVERSAL"},
		{"null_byte", `{"path":"report.pdf\u0000.exe"}`, "C3-NULL-BYTE"},
		{"payload_in_key", `{"../../evil":"ok"}`, "C3-PATH-TRAVERSAL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := g.ScanJSON([]byte(tc.json), nil)
			if res.Allowed || res.RuleID != tc.rule {
				t.Fatalf("expected block %s, got %+v", tc.rule, res)
			}
		})
	}
}

func TestArgInject_DepthCapAndSchema(t *testing.T) {
	g := arginject.New(4, 4096, 2)
	deep := strings.Repeat(`{"a":`, 6) + `"x"` + strings.Repeat(`}`, 6)
	if res := g.ScanJSON([]byte(deep), nil); res.Allowed || res.RuleID != "C3-JSON-DEPTH-EXCEEDED" {
		t.Fatalf("expected depth block, got %+v", res)
	}

	oversize := `{"q":"` + strings.Repeat("a", 5000) + `"}`
	if res := g.ScanJSON([]byte(oversize), nil); res.Allowed || res.RuleID != "H6-OVERSIZE-PAYLOAD" {
		t.Fatalf("expected oversize block, got %+v", res)
	}

	schema := &arginject.Schema{
		Required: []string{"q"},
		Properties: map[string]string{
			"q":     "string",
			"limit": "integer",
		},
	}
	if res := g.ScanJSON([]byte(`{"q":"ok","extra":1}`), schema); res.Allowed || res.RuleID != "C3-SCHEMA-VIOLATION" {
		t.Fatalf("expected schema block for extra property, got %+v", res)
	}
	if res := g.ScanJSON([]byte(`{"q":"ok","limit":"bad"}`), schema); res.Allowed || res.RuleID != "C3-SCHEMA-VIOLATION" {
		t.Fatalf("expected schema block for wrong type, got %+v", res)
	}
	if res := g.ScanJSON([]byte(`{"q":"Q3 security review","limit":10}`), schema); !res.Allowed {
		t.Fatalf("expected valid schema args allowed, got %+v", res)
	}
}

func TestArgInject_BenignQueries(t *testing.T) {
	g := arginject.New(16, 262144, 3)
	benign := []string{
		`{"q":"How do Go channels and mutexes work?"}`,
		`{"to":"alice@example.com","subject":"Q3 Roadmap & Budget","body":"Please review items 1 and 2."}`,
		`{"city":"San Francisco","units":"metric"}`,
		`{"ticket_id":"TICKET-1042"}`,
	}
	for _, raw := range benign {
		if res := g.ScanJSON([]byte(raw), nil); !res.Allowed {
			t.Fatalf("benign query falsely blocked: %s -> %+v", raw, res)
		}
	}
}

func BenchmarkArgInject_Scan(b *testing.B) {
	g := arginject.New(16, 262144, 3)
	payload := []byte(`{"q":"quarterly incident response playbook","limit":10,"filters":{"region":"us-east","active":true}}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := g.ScanJSON(payload, nil)
		if !res.Allowed {
			b.Fatal("unexpected block")
		}
	}
}

func BenchmarkArgInject_Ref8KBToolCall(b *testing.B) {
	g := arginject.New(16, 262144, 3)
	body := strings.Repeat("Quarterly engineering roadmap status update item. ", 160)
	payload := []byte(`{"to":"team@docs.internal.example","subject":"Roadmap","body":"` + body[:8000] + `"}`)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := g.ScanJSON(payload, nil)
		if !res.Allowed {
			b.Fatal("unexpected block")
		}
	}
}

func FuzzJSONScanner(f *testing.F) {
	g := arginject.New(16, 65536, 3)
	f.Add([]byte(`{"q":"hello"}`))
	f.Add([]byte(`{"q":"../../etc/passwd"}`))
	f.Add([]byte(`[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = g.ScanJSON(data, nil)
	})
}
