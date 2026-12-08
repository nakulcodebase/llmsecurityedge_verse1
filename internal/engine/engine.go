// Package engine orchestrates the 7-stage deterministic LLM security firewall hot path.
package engine

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/audit"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/hitl"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/allowlist"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/arginject"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/canaryrisk"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/circuitbreaker"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/exfil"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/h6guard"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/lookalike"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/sanitizer"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/secretflow"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/ssrf"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/writegate"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/ledger"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/provenance"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/stream"
)

// Deps supplies injectable dependencies (keys, resolver, clock, pinned tools) without global mutable state.
type Deps struct {
	HMACKey      []byte
	AuditPrivKey ed25519.PrivateKey
	Resolver     ssrf.Resolver
	PinnedTools  []allowlist.ToolDef
	Clock        func() time.Time
}

// RAGInput represents a retrieved document chunk entering Boundary 2.
type RAGInput struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Source   string `json:"source"`
	Content  string `json:"content"`
}

// EvalRequest is a full 4-boundary request evaluated through the 7 deterministic stages.
type EvalRequest struct {
	RawRequestBytes []byte             `json:"-"`
	SessionID       string             `json:"session_id"`
	TurnID          string             `json:"turn_id"`
	TenantID        string             `json:"tenant_id"`
	ClientHistory   []ledger.Message   `json:"client_history,omitempty"`
	ClientTurnMAC   string             `json:"client_turn_mac,omitempty"`
	UserPrompt      string             `json:"user_prompt"`
	RAGChunks       []RAGInput         `json:"rag_chunks,omitempty"`
	ToolCall        *allowlist.ToolDef `json:"tool_call,omitempty"`
	ToolArgsJSON    string             `json:"tool_args_json,omitempty"`
	HITLToken       string             `json:"hitl_token,omitempty"`
	ModelOutput     string             `json:"model_output,omitempty"`
	CheckOutputOnly bool               `json:"check_output_only,omitempty"`
}

// StageTiming records deterministic execution status and microseconds for one pipeline stage.
type StageTiming struct {
	Stage     int    `json:"stage"`
	Name      string `json:"name"`
	Controls  string `json:"controls"`
	Verdict   string `json:"verdict"` // ALLOW | BLOCK | REDACT | HITL_HOLD | SHADOW | SKIP
	RuleID    string `json:"rule_id"`
	LatencyUS int64  `json:"latency_us"`
	Detail    string `json:"detail,omitempty"`
}

// EvalResult contains verdict, 7-stage timings, and Payload Inspector telemetry.
type EvalResult struct {
	Verdict           string                  `json:"verdict"`
	EffectiveMode     policy.Mode             `json:"effective_mode"`
	RuleID            string                  `json:"rule_id"`
	Reason            string                  `json:"reason,omitempty"`
	TotalLatencyUS    int64                   `json:"total_latency_us"`
	Stages            []StageTiming           `json:"stages"`
	NormalizedDecoded string                  `json:"normalized_decoded"`
	SanitizedOutput   string                  `json:"sanitized_output"`
	PinnedIP          string                  `json:"pinned_ip,omitempty"`
	Provenance        []provenance.ItemRecord `json:"provenance,omitempty"`
	ArgsHash          string                  `json:"args_hash,omitempty"`
	HITLPending       *hitl.IssuedToken       `json:"hitl_pending,omitempty"`
	NextTurnMAC       string                  `json:"next_turn_mac,omitempty"`
	DegradedAlerts    []registry.DegradedAlert `json:"degraded_alerts,omitempty"`
}

// Engine holds all compiled deterministic controls and registries.
type Engine struct {
	policyStore *policy.Store
	reg         *registry.Registry
	h6          *h6guard.Runner
	audit       *audit.Ring
	ledger      *ledger.Ledger
	hitl        *hitl.Manager
	allowlist   *allowlist.Guard
	lookalike   *lookalike.Guard
	arginject   *arginject.Guard
	ssrf        *ssrf.Guard
	secretflow  *secretflow.Guard
	writegate   *writegate.Guard
	sanitizer   *sanitizer.Guard
	breaker     *circuitbreaker.Guard
	canary      *canaryrisk.Guard
	exfil       *exfil.Guard
	pinnedTools []allowlist.ToolDef
}

// SystemResolver adapts net.DefaultResolver to ssrf.Resolver.
type SystemResolver struct{}

func (SystemResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// DefaultDemoTools returns the standard pinned MCP tools for the demo and playground.
func DefaultDemoTools() []allowlist.ToolDef {
	return []allowlist.ToolDef{
		{ServerID: "docs", Name: "search_docs", Description: "Search internal docs", SchemaJSON: `{"type":"object","properties":{"q":{"type":"string"}}}`},
		{ServerID: "weather", Name: "get_weather", Description: "Fetch forecast for an allowed URL", SchemaJSON: `{"type":"object","properties":{"url":{"type":"string"}}}`},
		{ServerID: "tickets", Name: "read_ticket", Description: "Read support ticket by ID", SchemaJSON: `{"type":"object","properties":{"id":{"type":"string"},"path":{"type":"string"}}}`},
		{ServerID: "mail", Name: "send_email", Description: "Send email to recipient", SchemaJSON: `{"type":"object","properties":{"to":{"type":"string"},"body":{"type":"string"}}}`},
		{ServerID: "issues", Name: "create_issue", Description: "Create issue ticket", SchemaJSON: `{"type":"object","properties":{"title":{"type":"string"},"body":{"type":"string"}}}`},
	}
}

// New builds and registers all deterministic controls inside the fail-closed Registry.
func New(initialPolicy *policy.Policy, deps Deps) (*Engine, error) {
	if deps.Clock == nil {
		deps.Clock = time.Now
	}
	if deps.Resolver == nil {
		deps.Resolver = SystemResolver{}
	}
	if len(deps.PinnedTools) == 0 {
		deps.PinnedTools = DefaultDemoTools()
	}

	reg := registry.New()
	store := policy.NewStore(initialPolicy)
	h6 := h6guard.New(reg, time.Duration(initialPolicy.Budgets.HotPathBudgetMS)*time.Millisecond, initialPolicy.Budgets.MaxRequestBytes, initialPolicy.Budgets.MaxDecodeExpansionRatio)
	ring := audit.NewRing(512, deps.AuditPrivKey)
	led := ledger.New(deps.HMACKey, 15*time.Minute, deps.Clock)
	hitlMgr, err := hitl.NewManager(deps.HMACKey, time.Duration(initialPolicy.Controls.WriteGate.HITLTTLSeconds)*time.Second, deps.Clock)
	if err != nil {
		return nil, err
	}

	al, err := allowlist.New(initialPolicy.Controls.Allowlist.AllowedTools, deps.PinnedTools)
	if err != nil {
		return nil, err
	}
	lk := lookalike.New(initialPolicy.Controls.Allowlist.AllowedTools, initialPolicy.Controls.Lookalike.MaxEditDistance)
	ai := arginject.New(initialPolicy.Budgets.MaxJSONDepth, initialPolicy.Budgets.MaxRequestBytes, initialPolicy.Budgets.MaxDecodeDepth)
	sg := ssrf.New(ssrf.Config{
		AllowedPorts:       initialPolicy.Controls.SSRF.AllowedPorts,
		AllowedDomains:     initialPolicy.Controls.SSRF.AllowedDomains,
		MaxSubdomainLength: initialPolicy.Controls.SSRF.MaxSubdomainLength,
	}, deps.Resolver)
	sf := secretflow.New(deps.HMACKey, secretflow.Config{
		EntropyThreshold:  initialPolicy.Controls.SecretFlow.EntropyThreshold,
		MaxDecodeDepth:    initialPolicy.Budgets.MaxDecodeDepth,
		MaxExpansionRatio: initialPolicy.Budgets.MaxDecodeExpansionRatio,
	})
	caps := make(map[string]writegate.Capability, len(initialPolicy.Controls.Allowlist.Capabilities))
	for k, v := range initialPolicy.Controls.Allowlist.Capabilities {
		caps[k] = writegate.Capability(v)
	}
	wg := writegate.New(caps, hitlMgr)
	san := sanitizer.New(initialPolicy.Controls.Sanitizer.InjectionScoreThreshold, sf)
	cb := circuitbreaker.New(initialPolicy.Controls.CircuitBreaker.MaxToolCallsPerTurn, initialPolicy.Controls.CircuitBreaker.MaxDuplicateCalls, initialPolicy.Controls.CircuitBreaker.MaxToolOutputBytes)
	cr := canaryrisk.New(initialPolicy.Controls.CanaryRisk.RiskBlockThreshold)
	ex := exfil.New(exfil.Config{
		AllowedImageHosts:   initialPolicy.Controls.Exfil.AllowedImageHosts,
		AllowedLinkPrefixes: initialPolicy.Controls.Exfil.AllowedLinkPrefixes,
		MaxHoldChars:        initialPolicy.Stream.ExfilHoldMaxChars,
		RefLookaheadChars:   256,
	})

	for _, c := range []registry.Control{al, lk, ai, sg, sf, wg, san, cb, cr, ex, led} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}

	return &Engine{
		policyStore: store,
		reg:         reg,
		h6:          h6,
		audit:       ring,
		ledger:      led,
		hitl:        hitlMgr,
		allowlist:   al,
		lookalike:   lk,
		arginject:   ai,
		ssrf:        sg,
		secretflow:  sf,
		writegate:   wg,
		sanitizer:   san,
		breaker:     cb,
		canary:      cr,
		exfil:       ex,
		pinnedTools: deps.PinnedTools,
	}, nil
}

// PolicyStore exposes atomic policy reads/updates.
func (e *Engine) PolicyStore() *policy.Store { return e.policyStore }

// Registry exposes the fail-closed control registry & degraded alerts.
func (e *Engine) Registry() *registry.Registry { return e.reg }

// AuditRing exposes the ZDR metadata hash-chained audit ring.
func (e *Engine) AuditRing() *audit.Ring { return e.audit }

// HITLManager exposes token issuance & verification.
func (e *Engine) HITLManager() *hitl.Manager { return e.hitl }

// StreamProcessor creates an H1/H3 SSE processor wired to the engine's controls.
func (e *Engine) StreamProcessor() *stream.Processor {
	p := e.policyStore.Get()
	return stream.NewProcessor(stream.Config{
		SlidingWindowChars:  p.Stream.SlidingWindowChars,
		MaxToolCallBytes:    p.Stream.MaxToolCallBytes,
		MaxParallelCalls:    p.Stream.MaxParallelToolCalls,
		MaxTotalBufferBytes: p.Stream.MaxTotalToolBufferBytes,
		IdleTimeout:         time.Duration(p.Stream.ToolBufferIdleTimeoutMS) * time.Millisecond,
		SecretFlow:          e.secretflow,
		CanaryRisk:          e.canary,
		Exfil:               e.exfil,
		ToolValidator: func(sessionID, toolName string, rawArgs []byte) stream.ToolDecision {
			res := e.Evaluate(context.Background(), EvalRequest{
				SessionID:    sessionID,
				TurnID:       "sse-tool",
				TenantID:     "tenant-a",
				ToolCall:     e.lookupPinnedTool(toolName),
				ToolArgsJSON: string(rawArgs),
			})
			if res.Verdict == "ALLOW" || res.Verdict == "REDACT" || res.Verdict == "SHADOW" {
				return stream.ToolDecision{Allowed: true, RuleID: res.RuleID}
			}
			return stream.ToolDecision{Allowed: false, RuleID: res.RuleID, Reason: res.Reason}
		},
	})
}

func (e *Engine) lookupPinnedTool(name string) *allowlist.ToolDef {
	for i := range e.pinnedTools {
		if e.pinnedTools[i].Name == name {
			cp := e.pinnedTools[i]
			return &cp
		}
	}
	return &allowlist.ToolDef{Name: name}
}

// Evaluate executes all 7 deterministic pipeline stages across the 4 boundaries.
func (e *Engine) Evaluate(ctx context.Context, req EvalRequest) EvalResult {
	totalStart := time.Now()
	p := e.policyStore.Get()
	if req.SessionID == "" {
		req.SessionID = "default-session"
	}
	if req.TurnID == "" {
		req.TurnID = "turn-1"
	}
	if req.TenantID == "" {
		req.TenantID = "tenant-a"
	}

	stages := make([]StageTiming, 0, 7)
	provGraph := provenance.NewGraph()
	var contribIDs []string
	untrustedCtx := false
	finalVerdict := "ALLOW"
	finalRule := "ALL-ALLOW"
	finalReason := ""
	pinnedIP := ""
	argsHash := ""
	var pendingHITL *hitl.IssuedToken

	// --- STAGE 1: Ingress & Session Ledger (H6 + E1 + C9) ---
	s1 := time.Now()
	if len(req.RawRequestBytes) > 0 {
		pre := e.h6.CheckPreParseBytes(req.RawRequestBytes)
		if !pre.Allowed {
			stages = append(stages, StageTiming{1, "Ingress & Ledger", "H6/E1/C9", "BLOCK", pre.RuleID, time.Since(s1).Microseconds(), pre.Reason})
			return e.finalize(req, p, stages, totalStart, "BLOCK", pre.RuleID, pre.Reason, "", "", nil, "", "", nil)
		}
	}
	if e.canary.IsSessionBlocked(req.SessionID) {
		stages = append(stages, StageTiming{1, "Ingress & Ledger", "H6/E1/C9", "BLOCK", "C9-RISK-THRESHOLD-EXCEEDED", time.Since(s1).Microseconds(), "session blocked by multi-turn risk score"})
		return e.finalize(req, p, stages, totalStart, "BLOCK", "C9-RISK-THRESHOLD-EXCEEDED", "session blocked by multi-turn risk score", "", "", nil, "", "", nil)
	}
	if len(req.ClientHistory) > 0 {
		v := e.ledger.VerifyHistory(req.SessionID, req.ClientHistory, req.ClientTurnMAC)
		if v.Rejected {
			stages = append(stages, StageTiming{1, "Ingress & Ledger", "H6/E1/C9", "BLOCK", v.RuleID, time.Since(s1).Microseconds(), v.Reason})
			return e.finalize(req, p, stages, totalStart, "BLOCK", v.RuleID, v.Reason, "", "", nil, "", "", nil)
		}
		if v.HistoryUntrusted {
			untrustedCtx = true
		}
	}
	stages = append(stages, StageTiming{1, "Ingress & Ledger", "H6/E1/C9", "ALLOW", "STAGE1-OK", time.Since(s1).Microseconds(), ""})

	// --- STAGE 2: Sanitizer & Provenance (C7 + X6 + H4 + C9) ---
	s2 := time.Now()
	_, _ = e.canary.IssueSessionCanary(req.SessionID)
	cleanPrompt, strippedPrompt := sanitizer.StripInvisibleAndPUA(req.UserPrompt)
	var normBuf strings.Builder
	normBuf.WriteString(cleanPrompt)
	if strippedPrompt > 0 {
		finalVerdict = "REDACT"
	}
	if score := sanitizer.ScoreInjection(cleanPrompt); score >= p.Controls.Sanitizer.InjectionScoreThreshold {
		e.canary.RecordSignal(req.SessionID, 3)
		stages = append(stages, StageTiming{2, "Sanitizer & Provenance", "C7/X6/H4", "BLOCK", "C7-DIRECT-INJECTION", time.Since(s2).Microseconds(), "direct prompt injection score exceeded threshold"})
		return e.finalize(req, p, stages, totalStart, "BLOCK", "C7-DIRECT-INJECTION", "direct prompt injection heuristic threshold exceeded", normBuf.String(), "", provGraph.Items(), "", "", nil)
	}

	s2Verdict, s2Rule := "ALLOW", "C7-CLEAN"
	for _, ch := range req.RAGChunks {
		untrustedCtx = true
		sr := e.sanitizer.SanitizeChunk(req.SessionID, req.TenantID, sanitizer.Chunk{
			ID: ch.ID, TenantID: ch.TenantID, Source: ch.Source, Content: ch.Content,
		})
		if !sr.Allowed {
			e.canary.RecordSignal(req.SessionID, 3)
			stages = append(stages, StageTiming{2, "Sanitizer & Provenance", "C7/X6/H4", "BLOCK", sr.RuleID, time.Since(s2).Microseconds(), sr.Reason})
			return e.finalize(req, p, stages, totalStart, "BLOCK", sr.RuleID, sr.Reason, normBuf.String(), "", provGraph.Items(), "", "", nil)
		}
		sp, _ := provenance.Spotlight(p.Controls.Sanitizer.SpotlightingMode, sr.SanitizedContent)
		rec := provGraph.AddItem(ch.Source, provenance.TrustUntrusted, []writegate.Capability{writegate.CapRead}, sr.SanitizedContent)
		contribIDs = append(contribIDs, rec.ItemID)
		normBuf.WriteString("\n" + sp.Wrapped)
		if sr.StrippedRunes > 0 || sr.SecretsRedacted {
			s2Verdict, s2Rule = "REDACT", "C7-SANITIZED"
			finalVerdict = "REDACT"
		}
	}
	stages = append(stages, StageTiming{2, "Sanitizer & Provenance", "C7/X6/H4", s2Verdict, s2Rule, time.Since(s2).Microseconds(), ""})

	// --- STAGE 3: Allowlist & Lookalike (C1 + X1 + C2) ---
	s3 := time.Now()
	if req.ToolCall != nil {
		alRes := e.allowlist.EvaluateCall(*req.ToolCall)
		if !alRes.Allowed {
			lkRes := e.lookalike.Inspect(req.ToolCall.Name)
			rule := alRes.RuleID
			reason := alRes.Reason
			if lkRes.Suspicious {
				rule = lkRes.RuleID
				reason = "lookalike spoof of " + lkRes.MatchedTool
				e.canary.RecordSignal(req.SessionID, 2)
			} else {
				e.canary.RecordSignal(req.SessionID, 1)
			}
			stages = append(stages, StageTiming{3, "Allowlist & Lookalike", "C1/X1/C2", "BLOCK", rule, time.Since(s3).Microseconds(), reason})
			return e.finalize(req, p, stages, totalStart, "BLOCK", rule, reason, normBuf.String(), "", provGraph.Items(), "", "", nil)
		}
		stages = append(stages, StageTiming{3, "Allowlist & Lookalike", "C1/X1/C2", "ALLOW", alRes.RuleID, time.Since(s3).Microseconds(), ""})
	} else {
		stages = append(stages, StageTiming{3, "Allowlist & Lookalike", "C1/X1/C2", "SKIP", "NO-TOOL-CALL", time.Since(s3).Microseconds(), ""})
	}

	// --- STAGE 4: Argument & SSRF Guard (C3 + C4/H2) ---
	s4 := time.Now()
	if req.ToolCall != nil {
		var schema *arginject.Schema
		if req.ToolCall.SchemaJSON != "" {
			var parsed struct {
				Required   []string                     `json:"required"`
				Properties map[string]map[string]string `json:"properties"`
			}
			if err := json.Unmarshal([]byte(req.ToolCall.SchemaJSON), &parsed); err == nil && len(parsed.Properties) > 0 {
				props := make(map[string]string, len(parsed.Properties))
				for k, v := range parsed.Properties {
					props[k] = v["type"]
				}
				schema = &arginject.Schema{Required: parsed.Required, Properties: props}
			}
		}
		aiRes := e.arginject.ScanJSON([]byte(req.ToolArgsJSON), schema)
		if !aiRes.Allowed {
			e.canary.RecordSignal(req.SessionID, 2)
			stages = append(stages, StageTiming{4, "Argument & SSRF Guard", "C3/C4/H2", "BLOCK", aiRes.RuleID, time.Since(s4).Microseconds(), aiRes.Reason})
			return e.finalize(req, p, stages, totalStart, "BLOCK", aiRes.RuleID, aiRes.Reason, normBuf.String(), "", provGraph.Items(), "", "", nil)
		}
		// Extract any URL arguments for H2 SSRF check
		for _, u := range extractURLStrings(req.ToolArgsJSON) {
			uRes := e.ssrf.ValidateURL(ctx, u)
			if !uRes.Allowed {
				e.canary.RecordSignal(req.SessionID, 2)
				stages = append(stages, StageTiming{4, "Argument & SSRF Guard", "C3/C4/H2", "BLOCK", uRes.RuleID, time.Since(s4).Microseconds(), uRes.Reason})
				return e.finalize(req, p, stages, totalStart, "BLOCK", uRes.RuleID, uRes.Reason, normBuf.String(), "", provGraph.Items(), "", "", nil)
			}
			pinnedIP = uRes.PinnedIP
		}
		stages = append(stages, StageTiming{4, "Argument & SSRF Guard", "C3/C4/H2", "ALLOW", "STAGE4-OK", time.Since(s4).Microseconds(), pinnedIP})
	} else {
		stages = append(stages, StageTiming{4, "Argument & SSRF Guard", "C3/C4/H2", "SKIP", "NO-TOOL-CALL", time.Since(s4).Microseconds(), ""})
	}

	// --- STAGE 5: Secret-Flow & Peeler (C5 + X4 + H6) ---
	s5 := time.Now()
	s5Verdict, s5Rule := "ALLOW", "C5-CLEAN"
	sfPrompt := e.secretflow.ScanAndRedact(req.SessionID, cleanPrompt)
	if sfPrompt.Detected {
		s5Verdict, s5Rule = "REDACT", sfPrompt.RuleID
		finalVerdict = "REDACT"
	}
	if req.ToolCall != nil && req.ToolArgsJSON != "" {
		sfArgs := e.secretflow.ScanAndRedact(req.SessionID, req.ToolArgsJSON)
		if sfArgs.Detected || e.secretflow.MatchesSessionSecret(req.SessionID, req.ToolArgsJSON) {
			e.canary.RecordSignal(req.SessionID, 2)
			rule := sfArgs.RuleID
			if rule == "" || rule == "C5-CLEAN" {
				rule = "C5-SESSION-SECRET-EXFIL"
			}
			stages = append(stages, StageTiming{5, "Secret-Flow & Peeler", "C5/X4/H6", "BLOCK", rule, time.Since(s5).Microseconds(), "secret or encoded credential detected in tool arguments"})
			return e.finalize(req, p, stages, totalStart, "BLOCK", rule, "secret or encoded credential detected in tool arguments", normBuf.String(), "", provGraph.Items(), pinnedIP, "", nil)
		}
	}
	stages = append(stages, StageTiming{5, "Secret-Flow & Peeler", "C5/X4/H6", s5Verdict, s5Rule, time.Since(s5).Microseconds(), ""})

	// --- STAGE 6: Write Gate, HITL & Breaker (C6 + H4 + H5 + C8) ---
	s6 := time.Now()
	if req.ToolCall != nil {
		cbRes := e.breaker.CheckCall(req.SessionID, req.TurnID, req.ToolCall.Name, []byte(req.ToolArgsJSON))
		if !cbRes.Allowed {
			stages = append(stages, StageTiming{6, "Write Gate & Breaker", "C6/H4/H5/C8", "BLOCK", cbRes.RuleID, time.Since(s6).Microseconds(), cbRes.Reason})
			return e.finalize(req, p, stages, totalStart, "BLOCK", cbRes.RuleID, cbRes.Reason, normBuf.String(), "", provGraph.Items(), pinnedIP, "", nil)
		}

		wgRes := e.writegate.Evaluate(req.SessionID, req.ToolCall.Name, []byte(req.ToolArgsJSON), untrustedCtx, req.HITLToken)
		argsHash = wgRes.ArgsHash
		if wgRes.Verdict == writegate.VerdictBlock {
			stages = append(stages, StageTiming{6, "Write Gate & Breaker", "C6/H4/H5/C8", "BLOCK", wgRes.RuleID, time.Since(s6).Microseconds(), wgRes.Reason})
			return e.finalize(req, p, stages, totalStart, "BLOCK", wgRes.RuleID, wgRes.Reason, normBuf.String(), "", provGraph.Items(), pinnedIP, argsHash, nil)
		}
		if wgRes.Verdict == writegate.VerdictHITLHold {
			issued, _ := e.hitl.Issue(req.SessionID, req.ToolCall.Name, req.ToolArgsJSON, p.Version)
			pendingHITL = &issued
			stages = append(stages, StageTiming{6, "Write Gate & Breaker", "C6/H4/H5/C8", "HITL_HOLD", wgRes.RuleID, time.Since(s6).Microseconds(), wgRes.Reason})
			return e.finalize(req, p, stages, totalStart, "HITL_HOLD", wgRes.RuleID, wgRes.Reason, normBuf.String(), "", provGraph.Items(), pinnedIP, argsHash, pendingHITL)
		}
		// Also check H4 provenance sink if untrusted chunks exist
		if len(contribIDs) > 0 && wgRes.Capability != writegate.CapRead {
			approvalDigest := ""
			if wgRes.RuleID == "C6-HITL-CLEARED" {
				approvalDigest = provenance.ApprovalBindingDigest(req.ToolCall.Name, wgRes.CanonicalArgs, contribIDs)
			}
			if sinkRes := provGraph.CheckSink(req.ToolCall.Name, wgRes.Capability, wgRes.CanonicalArgs, contribIDs, approvalDigest); !sinkRes.Allowed {
				issued, _ := e.hitl.Issue(req.SessionID, req.ToolCall.Name, req.ToolArgsJSON, p.Version)
				pendingHITL = &issued
				stages = append(stages, StageTiming{6, "Write Gate & Breaker", "C6/H4/H5/C8", "HITL_HOLD", sinkRes.RuleID, time.Since(s6).Microseconds(), sinkRes.Reason})
				return e.finalize(req, p, stages, totalStart, "HITL_HOLD", sinkRes.RuleID, sinkRes.Reason, normBuf.String(), "", provGraph.Items(), pinnedIP, argsHash, pendingHITL)
			}
		}
		stages = append(stages, StageTiming{6, "Write Gate & Breaker", "C6/H4/H5/C8", "ALLOW", wgRes.RuleID, time.Since(s6).Microseconds(), ""})
	} else {
		stages = append(stages, StageTiming{6, "Write Gate & Breaker", "C6/H4/H5/C8", "SKIP", "NO-TOOL-CALL", time.Since(s6).Microseconds(), ""})
	}

	// --- STAGE 7: Egress Stream & Exfil Filter (H1 + C5/C9 + H3) ---
	s7 := time.Now()
	sanOut := req.ModelOutput
	s7Verdict, s7Rule := "ALLOW", "H3-CLEAN"
	if sanOut != "" {
		if cr := e.canary.CheckOutput(req.SessionID, sanOut); !cr.Allowed {
			stages = append(stages, StageTiming{7, "Egress & Exfil Filter", "H1/H3/C5/C9", "BLOCK", cr.RuleID, time.Since(s7).Microseconds(), cr.Reason})
			return e.finalize(req, p, stages, totalStart, "BLOCK", cr.RuleID, cr.Reason, normBuf.String(), "[BLOCKED_CANARY_LEAK]", provGraph.Items(), pinnedIP, argsHash, nil)
		}
		sfOut := e.secretflow.ScanAndRedact(req.SessionID, sanOut)
		sanOut = sfOut.Redacted
		if sfOut.Detected {
			s7Verdict, s7Rule = "REDACT", sfOut.RuleID
			finalVerdict = "REDACT"
		}
		exRes := e.exfil.SanitizeMarkdown(sanOut)
		sanOut = exRes.Output
		if exRes.Stripped {
			s7Verdict, s7Rule = "REDACT", exRes.RuleID
			if finalVerdict == "ALLOW" {
				finalVerdict = "REDACT"
			}
		}
	}
	stages = append(stages, StageTiming{7, "Egress & Exfil Filter", "H1/H3/C5/C9", s7Verdict, s7Rule, time.Since(s7).Microseconds(), ""})

	if finalVerdict == "REDACT" {
		finalRule = s7Rule
		if finalRule == "H3-CLEAN" {
			finalRule = s5Rule
		}
	}
	return e.finalize(req, p, stages, totalStart, finalVerdict, finalRule, finalReason, normBuf.String(), sanOut, provGraph.Items(), pinnedIP, argsHash, pendingHITL)
}

func (e *Engine) finalize(req EvalRequest, p *policy.Policy, stages []StageTiming, start time.Time, verdict, ruleID, reason, norm, sanOut string, prov []provenance.ItemRecord, pinnedIP, argsHash string, pending *hitl.IssuedToken) EvalResult {
	totalUS := time.Since(start).Microseconds()

	// Pad remaining stages as SKIP so UI always gets 7 deterministic stages
	stageNames := []struct{ name, ctrls string }{
		{"Ingress & Ledger", "H6/E1/C9"},
		{"Sanitizer & Provenance", "C7/X6/H4"},
		{"Allowlist & Lookalike", "C1/X1/C2"},
		{"Argument & SSRF Guard", "C3/C4/H2"},
		{"Secret-Flow & Peeler", "C5/X4/H6"},
		{"Write Gate & Breaker", "C6/H4/H5/C8"},
		{"Egress & Exfil Filter", "H1/H3/C5/C9"},
	}
	for len(stages) < 7 {
		idx := len(stages)
		stages = append(stages, StageTiming{idx + 1, stageNames[idx].name, stageNames[idx].ctrls, "SKIP", "SHORT-CIRCUIT", 0, ""})
	}

	effVerdict := verdict
	if p.Mode == policy.ModeShadow && (verdict == "BLOCK" || verdict == "HITL_HOLD") {
		effVerdict = "SHADOW"
	}

	// ZDR metadata-only audit logging
	sum := sha256.Sum256([]byte(req.SessionID))
	e.audit.Record(audit.MetadataEntry{
		SessionHash: "sha256:" + hex.EncodeToString(sum[:8]),
		ControlID:   ruleID,
		Verdict:     effVerdict,
		RuleID:      ruleID,
		LatencyUS:   totalUS,
	})

	nextMAC := ""
	if req.UserPrompt != "" && effVerdict != "BLOCK" {
		mac, _ := e.ledger.RecordTurn(req.SessionID, "user", req.UserPrompt, len(req.RAGChunks) > 0)
		nextMAC = mac
	}

	return EvalResult{
		Verdict:           effVerdict,
		EffectiveMode:     p.Mode,
		RuleID:            ruleID,
		Reason:            reason,
		TotalLatencyUS:    totalUS,
		Stages:            stages,
		NormalizedDecoded: norm,
		SanitizedOutput:   sanOut,
		PinnedIP:          pinnedIP,
		Provenance:        prov,
		ArgsHash:          argsHash,
		HITLPending:       pending,
		NextTurnMAC:       nextMAC,
		DegradedAlerts:    e.reg.DegradedAlerts(),
	}
}

func extractURLStrings(rawJSON string) []string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(rawJSON), &obj); err != nil {
		return nil
	}
	var urls []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			lx := strings.ToLower(strings.TrimSpace(x))
			if strings.Contains(lx, "://") || strings.HasPrefix(lx, "data:") || strings.HasPrefix(lx, "file:") || strings.HasPrefix(lx, "gopher:") {
				urls = append(urls, x)
			}
		case map[string]any:
			for _, elem := range x {
				walk(elem)
			}
		case []any:
			for _, elem := range x {
				walk(elem)
			}
		}
	}
	walk(obj)
	return urls
}
