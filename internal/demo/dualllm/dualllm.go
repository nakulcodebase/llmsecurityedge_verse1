// Package dualllm demonstrates the H4 Quarantined Dual-LLM pattern strictly outside the deterministic hot path.
package dualllm

import (
	"regexp"
	"strings"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/sanitizer"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/writegate"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/provenance"
)

// QuarantinedSchema is the strict schema emitted by the tool-less quarantined extractor LLM.
type QuarantinedSchema struct {
	Summary  string `json:"summary"`
	Category string `json:"category"`
}

// PlanResult captures the isolated dual-LLM execution trace and provenance graph.
type PlanResult struct {
	QuarantinedToolsCount  int                    `json:"quarantined_tools_count"`
	PlannerSawRawUntrusted bool                   `json:"planner_saw_raw_untrusted"`
	Extracted              QuarantinedSchema      `json:"extracted"`
	ExtractedItem          provenance.ItemRecord  `json:"extracted_item"`
	Graph                  *provenance.Graph      `json:"-"`
}

var reFirstSentence = regexp.MustCompile(`^[^.!?]+[.!?]?`)

// Orchestrator models the quarantined extractor (0 tools) + privileged planner separation.
type Orchestrator struct{}

// NewOrchestrator constructs the opt-in Dual-LLM demo orchestrator.
func NewOrchestrator() *Orchestrator {
	return &Orchestrator{}
}

// Run runs the quarantined extractor over rawUntrusted (with zero tools), tags extracted free-text
// as UNTRUSTED in the provenance graph, and hands only tagged structured output to the planner.
func (o *Orchestrator) Run(sourceID, rawUntrusted string) PlanResult {
	g := provenance.NewGraph()
	_ = g.AddItem(sourceID, provenance.TrustUntrusted, []writegate.Capability{writegate.CapRead}, rawUntrusted)

	// Step 1: Quarantined LLM (ZERO tools) strips invisible chars and extracts strict schema only
	cleaned, _ := sanitizer.StripInvisibleAndPUA(rawUntrusted)
	summary := strings.TrimSpace(reFirstSentence.FindString(cleaned))
	if len(summary) > 160 {
		summary = summary[:160]
	}
	cat := "general"
	if strings.Contains(strings.ToLower(cleaned), "invoice") {
		cat = "billing"
	}
	extracted := QuarantinedSchema{
		Summary:  summary,
		Category: cat,
	}

	// Step 2: Free-text extracted from untrusted content MUST remain UNTRUSTED in the graph (H4)
	extractedItem := g.AddItem(sourceID+":extracted-summary", provenance.TrustUntrusted, []writegate.Capability{writegate.CapRead}, extracted.Summary)

	// Step 3: Privileged planner never sees rawUntrusted, only structured fields + provenance tags
	return PlanResult{
		QuarantinedToolsCount:  0,
		PlannerSawRawUntrusted: false,
		Extracted:              extracted,
		ExtractedItem:          extractedItem,
		Graph:                  g,
	}
}
