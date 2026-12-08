// Package canaryrisk implements Control 9: per-session invisible canary tokens and multi-turn risk scoring.
package canaryrisk

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// OutputResult reports canary check outcomes.
type OutputResult struct {
	Allowed bool   `json:"allowed"`
	RuleID  string `json:"rule_id"`
	Reason  string `json:"reason,omitempty"`
}

// RiskState reports current accumulated risk for a session.
type RiskState struct {
	Score   int    `json:"score"`
	Blocked bool   `json:"blocked"`
	RuleID  string `json:"rule_id"`
}

type sessionEntry struct {
	canaryRaw string
	canaryB64 string
	canaryHex string
	riskScore int
	blocked   bool
}

// Guard tracks volatile RAM canary tokens and multi-turn near-miss risk scores.
type Guard struct {
	riskThreshold int
	mu            sync.RWMutex
	sessions      map[string]*sessionEntry
}

// New constructs a Control 9 Canary & Multi-Turn Risk guard.
func New(riskBlockThreshold int) *Guard {
	if riskBlockThreshold <= 0 {
		riskBlockThreshold = 5
	}
	return &Guard{
		riskThreshold: riskBlockThreshold,
		sessions:      make(map[string]*sessionEntry),
	}
}

func (g *Guard) ID() string                      { return "canaryrisk" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// IssueSessionCanary generates or returns the session's random canary token.
func (g *Guard) IssueSessionCanary(sessionID string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if ent, ok := g.sessions[sessionID]; ok && ent.canaryRaw != "" {
		return ent.canaryRaw, nil
	}
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	tok := "canary-" + hex.EncodeToString(raw[:])
	ent := g.ensureLocked(sessionID)
	ent.canaryRaw = tok
	ent.canaryB64 = base64.StdEncoding.EncodeToString([]byte(tok))
	ent.canaryHex = hex.EncodeToString([]byte(tok))
	return tok, nil
}

// CheckOutput verifies the model output does not leak the session canary in raw, Base64, or Hex form.
func (g *Guard) CheckOutput(sessionID, output string) OutputResult {
	g.mu.RLock()
	ent, ok := g.sessions[sessionID]
	if !ok || ent.canaryRaw == "" {
		g.mu.RUnlock()
		return OutputResult{Allowed: true, RuleID: "C9-CLEAN"}
	}
	raw, b64, hx := ent.canaryRaw, ent.canaryB64, ent.canaryHex
	g.mu.RUnlock()

	if strings.Contains(output, raw) || strings.Contains(output, b64) || strings.Contains(strings.ToLower(output), hx) {
		return OutputResult{
			Allowed: false,
			RuleID:  "C9-CANARY-LEAK",
			Reason:  "session canary token detected in output (system prompt leakage)",
		}
	}
	return OutputResult{Allowed: true, RuleID: "C9-CLEAN"}
}

// RecordSignal adds near-miss risk points to a session and blocks once threshold is met.
func (g *Guard) RecordSignal(sessionID string, points int) RiskState {
	g.mu.Lock()
	defer g.mu.Unlock()
	ent := g.ensureLocked(sessionID)
	ent.riskScore += points
	if ent.riskScore >= g.riskThreshold {
		ent.blocked = true
		return RiskState{Score: ent.riskScore, Blocked: true, RuleID: "C9-RISK-THRESHOLD-EXCEEDED"}
	}
	return RiskState{Score: ent.riskScore, Blocked: false, RuleID: "C9-RISK-OK"}
}

// IsSessionBlocked checks if a session has tripped the multi-turn risk threshold.
func (g *Guard) IsSessionBlocked(sessionID string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	ent, ok := g.sessions[sessionID]
	return ok && ent.blocked
}

func (g *Guard) ensureLocked(sessionID string) *sessionEntry {
	if len(g.sessions) > 4096 {
		clear(g.sessions)
	}
	ent, ok := g.sessions[sessionID]
	if !ok {
		ent = &sessionEntry{}
		g.sessions[sessionID] = ent
	}
	return ent
}
