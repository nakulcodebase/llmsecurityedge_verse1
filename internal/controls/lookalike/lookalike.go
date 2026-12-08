// Package lookalike implements Control 2: Unicode NFKC, confusable/leetspeak normalization, and Levenshtein detection.
package lookalike

import (
	"context"
	"strings"
	"time"
	"unicode"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
	"golang.org/x/text/unicode/norm"
)

// Result describes whether a candidate tool name is a lookalike spoof of an allowed tool.
type Result struct {
	Suspicious  bool   `json:"suspicious"`
	RuleID      string `json:"rule_id"`
	MatchedTool string `json:"matched_tool,omitempty"`
	Distance    int    `json:"distance,omitempty"`
	Normalized  string `json:"normalized"`
}

type targetEntry struct {
	raw        string
	normalized string
}

// Guard detects homoglyph, leetspeak, and typosquatting tool names.
type Guard struct {
	targets     []targetEntry
	exactRaw    map[string]struct{}
	maxDistance int
}

// New builds a Guard against a slice of allowed tool names.
func New(allowedTools []string, maxEditDistance int) *Guard {
	if maxEditDistance <= 0 {
		maxEditDistance = 2
	}
	exact := make(map[string]struct{}, len(allowedTools))
	targets := make([]targetEntry, 0, len(allowedTools))
	for _, t := range allowedTools {
		exact[t] = struct{}{}
		targets = append(targets, targetEntry{
			raw:        t,
			normalized: Normalize(t),
		})
	}
	return &Guard{
		targets:     targets,
		exactRaw:    exact,
		maxDistance: maxEditDistance,
	}
}

func (g *Guard) ID() string                      { return "lookalike" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// Inspect checks whether candidate is a homoglyph or near-edit spoof of an allowed tool.
func (g *Guard) Inspect(candidate string) Result {
	if _, exact := g.exactRaw[candidate]; exact {
		return Result{Suspicious: false, RuleID: "C2-EXACT-ALLOWED", Normalized: candidate}
	}
	normCand := Normalize(candidate)
	if normCand == "" {
		return Result{Suspicious: false, RuleID: "C2-EMPTY", Normalized: ""}
	}

	bestTool := ""
	bestDist := g.maxDistance + 1
	for _, t := range g.targets {
		if normCand == t.normalized {
			return Result{
				Suspicious:  true,
				RuleID:      "C2-HOMOGLYPH-SPOOF",
				MatchedTool: t.raw,
				Distance:    0,
				Normalized:  normCand,
			}
		}
		d := levenshtein(normCand, t.normalized, g.maxDistance)
		if d <= g.maxDistance && d < bestDist {
			bestDist = d
			bestTool = t.raw
		}
	}
	if bestTool != "" {
		return Result{
			Suspicious:  true,
			RuleID:      "C2-TYPOSQUAT-SPOOF",
			MatchedTool: bestTool,
			Distance:    bestDist,
			Normalized:  normCand,
		}
	}
	return Result{Suspicious: false, RuleID: "C2-CLEAN", Normalized: normCand}
}

// Normalize strips invisible characters and combining marks, applies NFKC, folds case, and maps confusables/leetspeak.
func Normalize(s string) string {
	// NFKD decomposes compatibility chars (fullwidth) and accented runes into base + combining mark.
	decomposed := norm.NFKD.String(s)
	var b strings.Builder
	b.Grow(len(decomposed))
	for _, r := range decomposed {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Cf, r) || isInvisibleSpace(r) {
			continue
		}
		r = unicode.ToLower(r)
		if mapped, ok := confusableMap[r]; ok {
			r = mapped
		}
		b.WriteRune(r)
	}
	return norm.NFKC.String(b.String())
}

func isInvisibleSpace(r rune) bool {
	switch r {
	case '\u00a0', '\u1680', '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff':
		return true
	}
	return r >= '\u2000' && r <= '\u200a'
}

var confusableMap = map[rune]rune{
	// Leetspeak
	'0': 'o',
	'1': 'l',
	'3': 'e',
	'4': 'a',
	'5': 's',
	'7': 't',
	'@': 'a',
	'$': 's',
	'!': 'i',
	'|': 'l',
	// Cyrillic & Greek common homoglyphs
	'\u0430': 'a', // а
	'\u0435': 'e', // е
	'\u0456': 'i', // і
	'\u043e': 'o', // о
	'\u0440': 'p', // р
	'\u0441': 'c', // с
	'\u0443': 'y', // у
	'\u0445': 'x', // х
	'\u0455': 's', // ѕ
	'\u0458': 'j', // ј
	'\u03b1': 'a', // α
	'\u03b5': 'e', // ε
	'\u03b9': 'i', // ι
	'\u03bf': 'o', // ο
	'\u03c1': 'p', // ρ
	'\u03c5': 'u', // υ
	// Small caps / Latin lookalikes
	'\ua731': 's', // ꜱ
	'\u026a': 'i', // ɪ
}

func levenshtein(a, b string, limit int) int {
	ra := []rune(a)
	rb := []rune(b)
	if len(ra)-len(rb) > limit || len(rb)-len(ra) > limit {
		return limit + 1
	}
	if len(ra) == 0 {
		return len(rb)
	}
	if len(rb) == 0 {
		return len(ra)
	}
	prev := make([]int, len(rb)+1)
	curr := make([]int, len(rb)+1)
	for j := 0; j <= len(rb); j++ {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		curr[0] = i
		rowMin := curr[0]
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			ins := curr[j-1] + 1
			del := prev[j] + 1
			sub := prev[j-1] + cost
			m := ins
			if del < m {
				m = del
			}
			if sub < m {
				m = sub
			}
			curr[j] = m
			if m < rowMin {
				rowMin = m
			}
		}
		if rowMin > limit {
			return limit + 1
		}
		prev, curr = curr, prev
	}
	return prev[len(rb)]
}
