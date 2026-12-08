// Package circuitbreaker implements Control 8: per-turn call caps, duplicate-call loop detection, and tool output payload caps.
package circuitbreaker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/writegate"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// Result reports the Control 8 circuit breaker decision.
type Result struct {
	Allowed bool   `json:"allowed"`
	RuleID  string `json:"rule_id"`
	Calls   int    `json:"calls"`
	Reason  string `json:"reason,omitempty"`
}

type turnState struct {
	totalCalls int
	dupCounts  map[string]int
}

// Guard enforces per-turn tool execution limits in RAM.
type Guard struct {
	maxCallsPerTurn    int
	maxDuplicateCalls  int
	maxToolOutputBytes int

	mu    sync.Mutex
	turns map[string]*turnState
}

// New constructs an Execution Circuit Breaker guard.
func New(maxCallsPerTurn, maxDuplicateCalls, maxToolOutputBytes int) *Guard {
	if maxCallsPerTurn <= 0 {
		maxCallsPerTurn = 6
	}
	if maxDuplicateCalls <= 0 {
		maxDuplicateCalls = 2
	}
	if maxToolOutputBytes <= 0 {
		maxToolOutputBytes = 32768
	}
	return &Guard{
		maxCallsPerTurn:    maxCallsPerTurn,
		maxDuplicateCalls:  maxDuplicateCalls,
		maxToolOutputBytes: maxToolOutputBytes,
		turns:              make(map[string]*turnState),
	}
}

func (g *Guard) ID() string                      { return "circuitbreaker" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// CheckCall increments per-turn counters and blocks duplicate loops or excess calls.
func (g *Guard) CheckCall(sessionID, turnID, toolName string, rawArgs []byte) Result {
	canon, _, err := writegate.CanonicalizeJSON(rawArgs)
	if err != nil {
		canon = string(rawArgs)
	}
	callKey := hashCall(toolName, canon)
	turnKey := sessionID + ":" + turnID

	g.mu.Lock()
	defer g.mu.Unlock()
	ts, ok := g.turns[turnKey]
	if !ok {
		if len(g.turns) > 4096 {
			clear(g.turns)
		}
		ts = &turnState{dupCounts: make(map[string]int)}
		g.turns[turnKey] = ts
	}

	if ts.dupCounts[callKey] >= g.maxDuplicateCalls {
		return Result{
			Allowed: false,
			RuleID:  "C8-DUPLICATE-LOOP",
			Calls:   ts.totalCalls,
			Reason:  "duplicate tool call loop threshold exceeded",
		}
	}
	if ts.totalCalls >= g.maxCallsPerTurn {
		return Result{
			Allowed: false,
			RuleID:  "C8-MAX-CALLS-EXCEEDED",
			Calls:   ts.totalCalls,
			Reason:  "max tool calls per turn exceeded",
		}
	}
	ts.totalCalls++
	ts.dupCounts[callKey]++
	return Result{
		Allowed: true,
		RuleID:  "C8-ALLOW",
		Calls:   ts.totalCalls,
	}
}

// ShapeToolOutput enforces maxToolOutputBytes and marks truncated payloads deterministically.
func (g *Guard) ShapeToolOutput(output string) (string, bool) {
	if len(output) <= g.maxToolOutputBytes {
		return output, false
	}
	return output[:g.maxToolOutputBytes] + "\n...[TRUNCATED]", true
}

// StripFields removes disallowed/noisy fields from a JSON tool payload (BE-SHAPE) and truncates if oversized.
func (g *Guard) StripFields(rawJSON []byte, blockedFields []string) ([]byte, bool, error) {
	var obj map[string]any
	if err := json.Unmarshal(rawJSON, &obj); err != nil {
		return nil, false, err
	}
	stripped := false
	for _, f := range blockedFields {
		if _, exists := obj[f]; exists {
			delete(obj, f)
			stripped = true
		}
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, stripped, err
	}
	if len(out) > g.maxToolOutputBytes {
		shaped, _ := g.ShapeToolOutput(string(out))
		return []byte(shaped), true, nil
	}
	return out, stripped, nil
}

func hashCall(toolName, canonicalArgs string) string {
	h := sha256.New()
	h.Write([]byte(toolName))
	h.Write([]byte{0})
	h.Write([]byte(canonicalArgs))
	return hex.EncodeToString(h.Sum(nil))
}
