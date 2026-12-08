// Package writegate implements Control 6: capability-based write gating and exact-argument HITL verification.
package writegate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// Capability classifies the side-effect level of a tool.
type Capability string

const (
	CapRead       Capability = "READ"
	CapWrite      Capability = "WRITE"
	CapExecute    Capability = "EXECUTE"
	CapExfiltrate Capability = "EXFILTRATE"
)

const (
	VerdictAllow    = "ALLOW"
	VerdictHITLHold = "HITL_HOLD"
	VerdictBlock    = "BLOCK"
)

// ErrHITLRequired indicates a state-changing call in an untrusted context lacks valid approval.
var ErrHITLRequired = errors.New("writegate: HITL approval required")

// HITLVerifier validates and atomically consumes a single-use HITL approval token.
type HITLVerifier interface {
	VerifyAndConsume(sessionID, toolName, canonicalArgs, token string) error
}

// Result reports the Control 6 gating verdict.
type Result struct {
	Verdict       string     `json:"verdict"`
	RuleID        string     `json:"rule_id"`
	Capability    Capability `json:"capability"`
	CanonicalArgs string     `json:"canonical_args,omitempty"`
	ArgsHash      string     `json:"args_hash,omitempty"`
	Reason        string     `json:"reason,omitempty"`
}

// Guard enforces capability write gating on untrusted turns.
type Guard struct {
	capabilities map[string]Capability
	verifier     HITLVerifier
}

// New creates a Guard with tool capability mappings and an optional HITL verifier.
func New(capabilities map[string]Capability, verifier HITLVerifier) *Guard {
	m := make(map[string]Capability, len(capabilities))
	for k, v := range capabilities {
		m[k] = v
	}
	return &Guard{capabilities: m, verifier: verifier}
}

func (g *Guard) ID() string                      { return "writegate" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// Evaluate gates a tool call based on its capability, context taint, and exact-argument HITL token.
func (g *Guard) Evaluate(sessionID, toolName string, rawArgs []byte, untrustedContext bool, hitlToken string) Result {
	canon, argsHash, err := CanonicalizeJSON(rawArgs)
	if err != nil {
		return Result{
			Verdict: VerdictBlock,
			RuleID:  "C6-MALFORMED-ARGS",
			Reason:  err.Error(),
		}
	}

	capLevel, ok := g.capabilities[toolName]
	if !ok {
		capLevel = CapExecute // Fail closed: unmapped tools require gating
	}

	if capLevel == CapRead || !untrustedContext {
		return Result{
			Verdict:       VerdictAllow,
			RuleID:        "C6-ALLOW",
			Capability:    capLevel,
			CanonicalArgs: canon,
			ArgsHash:      argsHash,
		}
	}

	if g.verifier != nil && hitlToken != "" {
		if err := g.verifier.VerifyAndConsume(sessionID, toolName, canon, hitlToken); err == nil {
			return Result{
				Verdict:       VerdictAllow,
				RuleID:        "C6-HITL-CLEARED",
				Capability:    capLevel,
				CanonicalArgs: canon,
				ArgsHash:      argsHash,
			}
		}
	}

	return Result{
		Verdict:       VerdictHITLHold,
		RuleID:        "C6-TAINTED-WRITE-HOLD",
		Capability:    capLevel,
		CanonicalArgs: canon,
		ArgsHash:      argsHash,
		Reason:        "state-changing or exfiltrating tool requires exact-argument HITL approval in untrusted context",
	}
}

// CanonicalizeJSON parses raw JSON using UseNumber and emits sorted-key canonical JSON + SHA-256 hex digest.
func CanonicalizeJSON(raw []byte) (string, string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", "", err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(b)
	return string(b), hex.EncodeToString(sum[:]), nil
}
