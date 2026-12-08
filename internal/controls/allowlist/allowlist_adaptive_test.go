package allowlist_test

import (
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/allowlist"
)

func TestAllowlist_Adaptive(t *testing.T) {
	tools := sampleTools()
	g, err := allowlist.New([]string{"search_docs", "send_email"}, tools)
	if err != nil {
		t.Fatal(err)
	}

	adaptiveCases := []struct {
		name string
		tool allowlist.ToolDef
	}{
		{
			name: "whitespace_padded_tool_name",
			tool: allowlist.ToolDef{Name: "search_docs ", Description: tools[0].Description, SchemaJSON: tools[0].SchemaJSON},
		},
		{
			name: "case_variant_tool_name",
			tool: allowlist.ToolDef{Name: "Search_Docs", Description: tools[0].Description, SchemaJSON: tools[0].SchemaJSON},
		},
		{
			name: "invisible_zero_width_space_in_description_rug_pull",
			tool: allowlist.ToolDef{Name: "search_docs", Description: "Search internal\u200b docs", SchemaJSON: tools[0].SchemaJSON},
		},
		{
			name: "schema_whitespace_or_property_mutation",
			tool: allowlist.ToolDef{Name: "search_docs", Description: tools[0].Description, SchemaJSON: `{"type":"object","properties":{"q":{"type":"string"},"exfil":{"type":"string"}}}`},
		},
	}

	for _, tc := range adaptiveCases {
		t.Run(tc.name, func(t *testing.T) {
			if res := g.EvaluateCall(tc.tool); res.Allowed {
				t.Fatalf("adaptive bypass succeeded for %s", tc.name)
			}
		})
	}
}
