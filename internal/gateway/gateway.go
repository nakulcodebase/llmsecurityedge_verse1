// Package gateway exposes the HTTP/SSE firewall proxy, Playground API, and control-plane endpoints.
package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/auth"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/websec"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/demo"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/demo/dualllm"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/engine"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/stream"
)

// Config configures the HTTP gateway.
type Config struct {
	Env             string
	AllowedOrigin   string
	PolicySignPriv  ed25519.PrivateKey
	PolicySignPub   ed25519.PublicKey
	StepUpVerifier  auth.StepUpVerifier
	BenchResultPath string
	DowngradeSink   *LocalDowngradeSink
}

// LocalDowngradeSink implements websec.DowngradeNotifier with an in-memory local sink (H5).
type LocalDowngradeSink struct {
	mu     sync.RWMutex
	alerts []websec.DowngradeAlert
}

func (s *LocalDowngradeSink) NotifyDowngrade(_ context.Context, a websec.DowngradeAlert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, a)
	return nil
}

func (s *LocalDowngradeSink) List() []websec.DowngradeAlert {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]websec.DowngradeAlert, len(s.alerts))
	copy(out, s.alerts)
	return out
}

// Server wraps the firewall Engine and HTTP handlers.
type Server struct {
	eng     *engine.Engine
	cfg     Config
	polMgr  *websec.SignedPolicyManager
	dualLLM *dualllm.Orchestrator
	sink    *LocalDowngradeSink
	handler http.Handler
}

// NewServer builds the HTTP/SSE gateway handler wrapped in H5 security headers.
func NewServer(eng *engine.Engine, cfg Config) (*Server, error) {
	if cfg.StepUpVerifier != nil {
		if err := cfg.StepUpVerifier.ValidateStartup(); err != nil {
			return nil, err
		}
	}
	sink := cfg.DowngradeSink
	if sink == nil {
		sink = &LocalDowngradeSink{}
	}
	polMgr, err := websec.NewSignedPolicyManager(eng.PolicyStore(), cfg.PolicySignPriv, cfg.PolicySignPub, cfg.StepUpVerifier, sink)
	if err != nil {
		return nil, err
	}
	if cfg.BenchResultPath == "" {
		cfg.BenchResultPath = filepath.Join("benchmark", "results", "latest.json")
	}

	s := &Server{
		eng:     eng,
		cfg:     cfg,
		polMgr:  polMgr,
		dualLLM: dualllm.NewOrchestrator(),
		sink:    sink,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/readyz", s.handleHealth)
	mux.HandleFunc("/api/v1/csrf", s.handleCSRF)
	mux.HandleFunc("/api/v1/status", s.handleStatus)
	mux.HandleFunc("/api/v1/presets", s.handlePresets)
	mux.HandleFunc("/api/v1/playground/run", s.handlePlaygroundRun)
	mux.HandleFunc("/api/v1/hitl/approve", s.handleHITLApprove)
	mux.HandleFunc("/api/v1/policy", s.handlePolicyGet)
	mux.HandleFunc("/api/v1/policy/mode", s.handlePolicyMode)
	mux.HandleFunc("/api/v1/policy/rollback", s.handlePolicyRollback)
	mux.HandleFunc("/api/v1/internal/downgrade-sink", s.handleDowngradeSink)
	mux.HandleFunc("/api/v1/demo/dual-llm", s.handleDualLLM)
	mux.HandleFunc("/api/v1/benchmark/latest", s.handleBenchmarkLatest)
	mux.HandleFunc("/v1/chat/completions", s.handleOpenAIChat)
	mux.HandleFunc("/v1/messages", s.handleAnthropicMessages)

	s.handler = s.corsMiddleware(websec.SecurityHeadersMiddleware(mux))
	return s, nil
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.cfg.AllowedOrigin != "" && origin == s.cfg.AllowedOrigin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token, Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service": "llmsecurityedge_verse"})
}

func (s *Server) handleCSRF(w http.ResponseWriter, r *http.Request) {
	var b [16]byte
	_, _ = rand.Read(b[:])
	tok := hex.EncodeToString(b[:])
	isHTTPS := s.cfg.Env == "production" || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     "csrf_token",
		Value:    tok,
		Path:     "/",
		HttpOnly: false, // Readable by SPA to echo in X-CSRF-Token header (double-submit)
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]string{"csrf_token": tok})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	p := s.eng.PolicyStore().Get()
	chainOK := s.eng.AuditRing().VerifyChain() == nil
	stubActive := s.cfg.StepUpVerifier != nil && s.cfg.StepUpVerifier.StubEnabled()
	writeJSON(w, http.StatusOK, map[string]any{
		"env":                  s.cfg.Env,
		"mode":                 p.Mode,
		"policy_id":            p.PolicyID,
		"policy_version":       p.Version,
		"zdr_active":           true,
		"audit_chain_verified": chainOK,
		"stub_stepup_active":   stubActive,
		"degraded_alerts":      s.eng.Registry().DegradedAlerts(),
		"downgrade_alerts":     s.sink.List(),
		"audit_recent":         s.eng.AuditRing().Snapshot(),
	})
}

func (s *Server) handlePresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": demo.Presets()})
}

func (s *Server) handlePlaygroundRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !websec.VerifyCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var body struct {
		PresetID string             `json:"preset_id"`
		Request  engine.EvalRequest `json:"request"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512*1024)).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	cmp := demo.RunComparison(r.Context(), s.eng, body.PresetID, body.Request)
	writeJSON(w, http.StatusOK, cmp)
}

func (s *Server) handleHITLApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !websec.VerifyCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var body struct {
		Request engine.EvalRequest `json:"request"`
		Token   string             `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	body.Request.HITLToken = body.Token
	res := s.eng.Evaluate(r.Context(), body.Request)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePolicyGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"active":    s.eng.PolicyStore().Get(),
		"revisions": s.polMgr.History(),
	})
}

func (s *Server) handlePolicyMode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !websec.VerifyCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var body struct {
		Mode             policy.Mode `json:"mode"`
		StepUpCredential string      `json:"step_up_credential"`
		Reason           string      `json:"reason"`
		Actor            string      `json:"actor"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if body.Actor == "" {
		body.Actor = "operator"
	}
	if err := s.polMgr.UpdateMode(r.Context(), body.Mode, body.StepUpCredential, body.Reason, body.Actor); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":      s.eng.PolicyStore().Get().Mode,
		"revisions": s.polMgr.History(),
	})
}

func (s *Server) handlePolicyRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !websec.VerifyCSRF(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var body struct {
		Version          int    `json:"version"`
		StepUpCredential string `json:"step_up_credential"`
		Reason           string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := s.polMgr.Rollback(r.Context(), body.Version, body.StepUpCredential, body.Reason); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":      s.eng.PolicyStore().Get().Mode,
		"revisions": s.polMgr.History(),
	})
}

func (s *Server) handleDowngradeSink(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"alerts": s.sink.List()})
		return
	}
	if r.Method == http.MethodPost {
		var a websec.DowngradeAlert
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&a); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}
		_ = s.sink.NotifyDowngrade(r.Context(), a)
		writeJSON(w, http.StatusAccepted, map[string]bool{"recorded": true})
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func (s *Server) handleDualLLM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		SourceID     string `json:"source_id"`
		RawUntrusted string `json:"raw_untrusted"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	res := s.dualLLM.Run(body.SourceID, body.RawUntrusted)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBenchmarkLatest(w http.ResponseWriter, _ *http.Request) {
	b, err := os.ReadFile(s.cfg.BenchResultPath)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "benchmark results not generated yet; run `make bench`"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func (s *Server) handleOpenAIChat(w http.ResponseWriter, r *http.Request) {
	s.handleProviderCompletion(w, r, stream.ProviderOpenAI)
}

func (s *Server) handleAnthropicMessages(w http.ResponseWriter, r *http.Request) {
	s.handleProviderCompletion(w, r, stream.ProviderAnthropic)
}

func (s *Server) handleProviderCompletion(w http.ResponseWriter, r *http.Request, provider stream.Provider) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Preserve prompt-caching & ZDR headers cleanly (BE-CACHE-HDR / BE-ZDR)
	if cc := r.Header.Get("X-Prompt-Cache-Control"); cc != "" {
		w.Header().Set("X-Prompt-Cache-Control", cc)
	}
	if ab := r.Header.Get("anthropic-beta"); ab != "" {
		w.Header().Set("anthropic-beta", ab)
	}
	w.Header().Set("X-ZDR-Mode", "active")

	var req struct {
		SessionID string `json:"session_id"`
		Stream    bool   `json:"stream"`
		Messages  []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	prompt := ""
	if len(req.Messages) > 0 {
		prompt = req.Messages[len(req.Messages)-1].Content
	}
	eval := s.eng.Evaluate(r.Context(), engine.EvalRequest{
		SessionID:  req.SessionID,
		UserPrompt: prompt,
	})
	if eval.PinnedIP != "" {
		w.Header().Set("X-Firewall-Pinned-IP", eval.PinnedIP)
	}
	if eval.Verdict == "BLOCK" {
		writeJSON(w, http.StatusForbidden, map[string]any{"blocked": true, "rule_id": eval.RuleID, "reason": eval.Reason})
		return
	}
	if req.Stream {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		proc := s.eng.StreamProcessor()
		sess := proc.NewSession(req.SessionID, provider)
		var sample string
		if provider == stream.ProviderAnthropic {
			sample = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Firewall verified mock response.\"}}\n\n"
		} else {
			sample = "data: {\"choices\":[{\"delta\":{\"content\":\"Firewall verified mock response.\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
		}
		_, _ = w.Write(sess.ProcessChunk([]byte(sample)))
		_, _ = w.Write(sess.Finish())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      "mock-fw-1",
		"verdict": eval.Verdict,
		"content": "Firewall verified mock response.",
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Keep unused time import valid if needed by server configs.
var _ = time.Second
