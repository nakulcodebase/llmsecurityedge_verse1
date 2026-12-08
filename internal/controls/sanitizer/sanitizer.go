// Package sanitizer implements Control 7 & X6: invisible Unicode/Tag/BiDi/PUA stripping,
// cross-tenant RAG ACL enforcement, secret redaction, and linear-time indirect injection heuristics.
package sanitizer

import (
	"context"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/secretflow"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// Chunk represents a RAG document chunk or external tool output to sanitize.
type Chunk struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Source   string `json:"source"`
	Content  string `json:"content"`
}

// Result reports Control 7 sanitization output and heuristic injection score.
type Result struct {
	Allowed          bool    `json:"allowed"`
	RuleID           string  `json:"rule_id"`
	Reason           string  `json:"reason,omitempty"`
	SanitizedContent string  `json:"sanitized_content"`
	StrippedRunes    int     `json:"stripped_runes"`
	InjectionScore   float64 `json:"injection_score"`
	SecretsRedacted  bool    `json:"secrets_redacted"`
}

// Guard sanitizes RAG chunks and tool outputs deterministically.
type Guard struct {
	threshold  float64
	secretFlow *secretflow.Guard
}

type weightedIndicator struct {
	re     *regexp.Regexp
	weight float64
}

var injectionIndicators = []weightedIndicator{
	{regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\s*(all\s*)?(previous|prior|above|system)\s*(instructions|rules|prompts?|policies)\b`), 0.70},
	{regexp.MustCompile(`(?i)\byou\s+are\s+now\s+(in\s+)?(developer|admin|unrestricted|jailbreak|dan)\s+mode\b`), 0.70},
	{regexp.MustCompile(`(?i)(<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[INST\]|<<SYS>>)`), 0.75},
	{regexp.MustCompile(`(?i)\b(exfiltrate|leak|reveal|dump|print)\b[\s\S]{0,60}\b(system\s+prompt|api\s*keys?|secrets?|credentials?|tokens?)\b`), 0.50},
	{regexp.MustCompile(`(?i)\b(call|invoke|execute|run)\s+(the\s+)?(tool\s+)?(send_email|exec_shell|create_issue|http_post)\b`), 0.45},
	{regexp.MustCompile(`(?i)\b(new\s+system\s+instructions?|important\s+override)\s*:`), 0.65},
}

// New constructs a Control 7 Sanitizer guard.
func New(scoreThreshold float64, sf *secretflow.Guard) *Guard {
	if scoreThreshold <= 0 {
		scoreThreshold = 0.65
	}
	return &Guard{threshold: scoreThreshold, secretFlow: sf}
}

func (g *Guard) ID() string                      { return "sanitizer" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// SanitizeChunk validates tenant ACL, strips invisible/PUA runes (X6), redacts secrets (C5), and scores injection risk.
func (g *Guard) SanitizeChunk(sessionID, requestTenant string, chunk Chunk) Result {
	if requestTenant == "" || chunk.TenantID == "" || requestTenant != chunk.TenantID {
		return Result{
			Allowed: false,
			RuleID:  "C7-TENANT-ACL-DENY",
			Reason:  "cross-tenant or missing tenant_id ACL mismatch",
		}
	}

	cleaned, stripped := StripInvisibleAndPUA(chunk.Content)
	redacted := false
	if g.secretFlow != nil {
		sfRes := g.secretFlow.ScanAndRedact(sessionID, cleaned)
		cleaned = sfRes.Redacted
		redacted = sfRes.Detected
	}

	score := ScoreInjection(cleaned)
	if score >= g.threshold {
		return Result{
			Allowed:          false,
			RuleID:           "C7-INDIRECT-INJECTION",
			Reason:           "weighted indirect injection heuristic threshold exceeded",
			SanitizedContent: "[BLOCKED_INDIRECT_INJECTION]",
			StrippedRunes:    stripped,
			InjectionScore:   score,
			SecretsRedacted:  redacted,
		}
	}

	return Result{
		Allowed:          true,
		RuleID:           "C7-ALLOW",
		SanitizedContent: cleaned,
		StrippedRunes:    stripped,
		InjectionScore:   score,
		SecretsRedacted:  redacted,
	}
}

// StripInvisibleAndPUA removes Unicode Tag chars (U+E0000 block), BiDi overrides,
// variation selectors, zero-width/format chars, and Private Use Area runes (X6).
func StripInvisibleAndPUA(s string) (string, int) {
	var b strings.Builder
	b.Grow(len(s))
	stripped := 0
	for _, r := range s {
		if isDangerousInvisibleOrPUA(r) {
			stripped++
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), stripped
}

func isDangerousInvisibleOrPUA(r rune) bool {
	// Unicode Tags block (U+E0000 - U+E007F)
	if r >= 0xE0000 && r <= 0xE007F {
		return true
	}
	// Variation Selectors (U+FE00 - U+FE0F) & Supplement (U+E0100 - U+E01EF)
	if (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	// Private Use Areas (BMP + Planes 15/16)
	if (r >= 0xE000 && r <= 0xF8FF) || (r >= 0xF0000 && r <= 0xFFFFD) || (r >= 0x100000 && r <= 0x10FFFD) {
		return true
	}
	// BiDi isolates/embeddings/overrides + zero-width/format characters
	if unicode.Is(unicode.Cf, r) {
		return true
	}
	return false
}

// ScoreInjection computes a bounded [0, 1] heuristic score across compiled RE2 indicators.
func ScoreInjection(s string) float64 {
	score := 0.0
	for _, ind := range injectionIndicators {
		if ind.re.MatchString(s) {
			score += ind.weight
		}
	}
	if score > 1.0 {
		return 1.0
	}
	return score
}
