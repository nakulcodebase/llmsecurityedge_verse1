// Package allowlist implements Control 1: O(1) tool allowlist filtering and SHA-256 definition pinning.
package allowlist

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// ToolDef represents an MCP or function-calling tool definition.
type ToolDef struct {
	ServerID    string `json:"server_id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	SchemaJSON  string `json:"schema_json"`
}

// Result captures the deterministic decision of Control 1.
type Result struct {
	Allowed  bool   `json:"allowed"`
	RuleID   string `json:"rule_id"`
	PinHash  string `json:"pin_hash,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// Guard implements O(1) allowlist and SHA-256 definition pinning.
type Guard struct {
	allowed map[string]struct{}
	pins    map[string]string
}

// New constructs a Guard from allowed tool names and pinned tool definitions.
func New(allowedNames []string, pinnedDefs []ToolDef) (*Guard, error) {
	if len(allowedNames) == 0 {
		return nil, errors.New("allowlist: allowedNames must not be empty")
	}
	allowed := make(map[string]struct{}, len(allowedNames))
	for _, n := range allowedNames {
		if n == "" {
			return nil, errors.New("allowlist: empty tool name")
		}
		allowed[n] = struct{}{}
	}
	pins := make(map[string]string, len(pinnedDefs))
	for _, td := range pinnedDefs {
		if _, ok := allowed[td.Name]; !ok {
			continue
		}
		h, err := PinHash(td)
		if err != nil {
			return nil, err
		}
		pins[td.Name] = h
	}
	return &Guard{allowed: allowed, pins: pins}, nil
}

func (g *Guard) ID() string                      { return "allowlist" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// FilterList filters tools/list down to only allowlisted and pin-verified tools.
func (g *Guard) FilterList(tools []ToolDef) []ToolDef {
	out := make([]ToolDef, 0, len(tools))
	for _, td := range tools {
		if res := g.EvaluateCall(td); res.Allowed {
			out = append(out, td)
		}
	}
	return out
}

// EvaluateCall verifies O(1) allowlist membership and SHA-256 definition pinning.
func (g *Guard) EvaluateCall(td ToolDef) Result {
	if _, ok := g.allowed[td.Name]; !ok {
		return Result{Allowed: false, RuleID: "C1-UNLISTED-TOOL", Reason: "tool not in O(1) allowlist"}
	}
	expectedPin, hasPin := g.pins[td.Name]
	if !hasPin {
		return Result{Allowed: false, RuleID: "C1-UNPINNED-TOOL", Reason: "tool missing SHA-256 pin"}
	}
	actualPin, err := PinHash(td)
	if err != nil {
		return Result{Allowed: false, RuleID: "C1-INVALID-SCHEMA", Reason: err.Error()}
	}
	if actualPin != expectedPin {
		return Result{Allowed: false, RuleID: "C1-PIN-MISMATCH", PinHash: actualPin, Reason: "tool definition hash mismatch (rug pull)"}
	}
	return Result{Allowed: true, RuleID: "C1-ALLOW", PinHash: actualPin}
}

// PinHash computes a deterministic SHA-256 digest over tool name, exact description, and canonicalized schema JSON.
func PinHash(td ToolDef) (string, error) {
	schemaCanonical := td.SchemaJSON
	if schemaCanonical == "" {
		schemaCanonical = "{}"
	}
	var parsed any
	if err := json.Unmarshal([]byte(schemaCanonical), &parsed); err != nil {
		return "", fmt.Errorf("allowlist: invalid schema JSON for %s: %w", td.Name, err)
	}
	normSchema, err := json.Marshal(parsed)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(td.Name))
	h.Write([]byte{0})
	h.Write([]byte(td.Description))
	h.Write([]byte{0})
	h.Write(normSchema)
	return hex.EncodeToString(h.Sum(nil)), nil
}
