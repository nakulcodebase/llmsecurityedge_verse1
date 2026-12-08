// Package provenance implements H4 per-item origin metadata, capability data-flow gating,
// value-bound HITL digests, and unpredictable per-request spotlighting.
package provenance

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/sanitizer"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/writegate"
)

// TrustLevel indicates origin trustworthiness for an item or extracted field.
type TrustLevel string

const (
	TrustTrusted   TrustLevel = "TRUSTED"
	TrustUntrusted TrustLevel = "UNTRUSTED"
)

// ItemRecord tracks per-item origin metadata without persisting raw text in audit logs.
type ItemRecord struct {
	ItemID       string                 `json:"item_id"`
	SourceID     string                 `json:"source_id"`
	TrustLevel   TrustLevel             `json:"trust_level"`
	AllowedSinks []writegate.Capability `json:"allowed_sinks"`
	ContentHash  string                 `json:"content_hash"`
}

// SinkResult captures the H4 capability-graph decision.
type SinkResult struct {
	Allowed         bool   `json:"allowed"`
	RuleID          string `json:"rule_id"`
	Reason          string `json:"reason,omitempty"`
	BlockedByItemID string `json:"blocked_by_item_id,omitempty"`
	RequiredDigest  string `json:"required_digest,omitempty"`
}

// SpotlightResult holds the delimiter/Base64 spotlighted output and random nonce.
type SpotlightResult struct {
	Mode          string `json:"mode"`
	Nonce         string `json:"nonce,omitempty"`
	StrippedRunes int    `json:"stripped_runes"`
	Wrapped       string `json:"wrapped"`
}

// Graph stores per-item provenance records and enforces capability sink checks.
type Graph struct {
	mu    sync.RWMutex
	seq   int
	items map[string]ItemRecord
}

// NewGraph initializes a per-turn/session provenance data-flow graph.
func NewGraph() *Graph {
	return &Graph{items: make(map[string]ItemRecord)}
}

// AddItem registers a retrieved chunk or tool-output field with explicit origin metadata.
func (g *Graph) AddItem(sourceID string, trust TrustLevel, allowedSinks []writegate.Capability, content string) ItemRecord {
	sum := sha256.Sum256([]byte(content))
	sinksCopy := make([]writegate.Capability, len(allowedSinks))
	copy(sinksCopy, allowedSinks)

	g.mu.Lock()
	defer g.mu.Unlock()
	g.seq++
	id := fmt.Sprintf("item-%d-%s", g.seq, hex.EncodeToString(sum[:4]))
	rec := ItemRecord{
		ItemID:       id,
		SourceID:     sourceID,
		TrustLevel:   trust,
		AllowedSinks: sinksCopy,
		ContentHash:  hex.EncodeToString(sum[:]),
	}
	g.items[id] = rec
	return rec
}

// Items returns all recorded provenance items in deterministic order.
func (g *Graph) Items() []ItemRecord {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]ItemRecord, 0, len(g.items))
	for _, it := range g.items {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ItemID < out[j].ItemID })
	return out
}

// CheckSink verifies whether a tool capability sink is permitted given the contributing item IDs
// and an optional value-bound HITL clearance digest.
func (g *Graph) CheckSink(toolName string, sink writegate.Capability, rawArgs string, contributingIDs []string, approvalDigest string) SinkResult {
	canon, _, err := writegate.CanonicalizeJSON([]byte(rawArgs))
	if err != nil {
		return SinkResult{Allowed: false, RuleID: "H4-MALFORMED-ARGS", Reason: err.Error()}
	}
	expectedDigest := ApprovalBindingDigest(toolName, canon, contributingIDs)

	g.mu.RLock()
	defer g.mu.RUnlock()

	for _, id := range contributingIDs {
		rec, ok := g.items[id]
		if !ok {
			return SinkResult{
				Allowed:         false,
				RuleID:          "H4-UNKNOWN-PROVENANCE",
				Reason:          "contributing provenance item unknown (fail-closed)",
				BlockedByItemID: id,
				RequiredDigest:  expectedDigest,
			}
		}
		if rec.TrustLevel == TrustTrusted || containsCap(rec.AllowedSinks, sink) {
			continue
		}
		if approvalDigest != "" && hmac.Equal([]byte(approvalDigest), []byte(expectedDigest)) {
			continue
		}
		return SinkResult{
			Allowed:         false,
			RuleID:          "H4-PROVENANCE-SINK-DENIED",
			Reason:          fmt.Sprintf("item %s (%s) cannot flow to %s without specific value-bound HITL approval", rec.ItemID, rec.SourceID, sink),
			BlockedByItemID: rec.ItemID,
			RequiredDigest:  expectedDigest,
		}
	}

	return SinkResult{Allowed: true, RuleID: "H4-ALLOW", RequiredDigest: expectedDigest}
}

// ApprovalBindingDigest binds a HITL approval strictly to toolName, canonical JSON args, and exact contributing item IDs.
func ApprovalBindingDigest(toolName, canonicalArgs string, itemIDs []string) string {
	sorted := make([]string, len(itemIDs))
	copy(sorted, itemIDs)
	sort.Strings(sorted)

	h := sha256.New()
	h.Write([]byte(toolName))
	h.Write([]byte{0})
	h.Write([]byte(canonicalArgs))
	h.Write([]byte{0})
	h.Write([]byte(strings.Join(sorted, ",")))
	return hex.EncodeToString(h.Sum(nil))
}

// Spotlight strips invisible/tag/BiDi/PUA runes FIRST (X6), then wraps untrusted text
// with per-request cryptographically random delimiters (or Base64 encoding).
func Spotlight(mode, raw string) (SpotlightResult, error) {
	cleaned, stripped := sanitizer.StripInvisibleAndPUA(raw)
	if strings.EqualFold(mode, "base64") {
		encoded := base64.StdEncoding.EncodeToString([]byte(cleaned))
		return SpotlightResult{
			Mode:          "base64",
			StrippedRunes: stripped,
			Wrapped:       "<<<UNTRUSTED_BASE64>>>\n" + encoded + "\n<<<END_UNTRUSTED_BASE64>>>",
		}, nil
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return SpotlightResult{}, err
	}
	nonce := hex.EncodeToString(rnd[:])
	safeBody := strings.ReplaceAll(cleaned, nonce, "[STRIPPED_MARKER]")
	wrapped := fmt.Sprintf("<<<UNTRUSTED_DATA_%s>>>\n%s\n<<<END_UNTRUSTED_DATA_%s>>>", nonce, safeBody, nonce)
	return SpotlightResult{
		Mode:          "delimiter",
		Nonce:         nonce,
		StrippedRunes: stripped,
		Wrapped:       wrapped,
	}, nil
}

func containsCap(list []writegate.Capability, target writegate.Capability) bool {
	for _, c := range list {
		if c == target {
			return true
		}
	}
	return false
}
