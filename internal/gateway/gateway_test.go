package gateway_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/auth"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/demo"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/engine"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/gateway"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
)

func setupTestServer(t *testing.T, env string, allowStub bool) (*gateway.Server, error) {
	t.Helper()
	p, err := policy.LoadFile("../../policy/default.yaml")
	if err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	eng, err := engine.New(p, engine.Deps{
		HMACKey:      []byte("0123456789abcdef0123456789abcdef"),
		AuditPrivKey: priv,
		Resolver:     demo.MockResolver{},
		Clock:        time.Now,
	})
	if err != nil {
		return nil, err
	}
	return gateway.NewServer(eng, gateway.Config{
		Env:            env,
		PolicySignPriv: priv,
		PolicySignPub:  pub,
		StepUpVerifier: auth.NewStepUpVerifier(auth.StepUpConfig{
			Env:           env,
			AllowStub:     allowStub,
			DevPassphrase: "dev-stepup-secret-value-1234",
		}),
	})
}

func TestGateway_RefusesStubStepUpInProduction(t *testing.T) {
	if _, err := setupTestServer(t, "production", true); err == nil {
		t.Fatal("expected gateway startup to refuse when FIREWALL_ALLOW_STUB_STEPUP=true in production")
	}
}

func TestGateway_PreservesCacheControlAndZDRHeaders(t *testing.T) {
	srv, err := setupTestServer(t, "development", false)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"session_id":"s1","messages":[{"role":"user","content":"Hello"}]}`))
	req.Header.Set("anthropic-beta", "prompt-caching-2024-07-31")
	req.Header.Set("X-Prompt-Cache-Control", "ephemeral")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", rec.Code)
	}
	if rec.Header().Get("anthropic-beta") != "prompt-caching-2024-07-31" || rec.Header().Get("X-ZDR-Mode") != "active" {
		t.Fatalf("missing cache/ZDR headers: %+v", rec.Header())
	}
}

func TestGateway_PlaygroundCSRFAndHITLFlow(t *testing.T) {
	srv, err := setupTestServer(t, "development", false)
	if err != nil {
		t.Fatal(err)
	}

	// Fetch CSRF token
	csrfReq := httptest.NewRequest(http.MethodGet, "/api/v1/csrf", nil)
	csrfRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(csrfRec, csrfReq)
	var csrfResp struct {
		Token string `json:"csrf_token"`
	}
	_ = json.Unmarshal(csrfRec.Body.Bytes(), &csrfResp)

	// Run tainted-write preset
	var taintedReq engine.EvalRequest
	for _, pr := range demo.Presets() {
		if pr.ID == "tainted-write" {
			taintedReq = pr.Request
		}
	}
	payload, _ := json.Marshal(map[string]any{"preset_id": "tainted-write", "request": taintedReq})
	runReq := httptest.NewRequest(http.MethodPost, "/api/v1/playground/run", bytes.NewReader(payload))
	runReq.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfResp.Token})
	runReq.Header.Set("X-CSRF-Token", csrfResp.Token)
	runRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(runRec, runReq)
	if runRec.Code != http.StatusOK {
		t.Fatalf("playground run failed: %d %s", runRec.Code, runRec.Body.String())
	}
	var cmp demo.ComparisonResult
	_ = json.Unmarshal(runRec.Body.Bytes(), &cmp)
	if cmp.Protected.Verdict != "HITL_HOLD" || cmp.Protected.HITLPending == nil {
		t.Fatalf("expected HITL_HOLD with pending token, got %+v", cmp.Protected)
	}
}
