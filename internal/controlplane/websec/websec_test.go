package websec_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/auth"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/websec"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
)

type sinkNotifier struct {
	alerts []websec.DowngradeAlert
}

func (s *sinkNotifier) NotifyDowngrade(_ context.Context, a websec.DowngradeAlert) error {
	s.alerts = append(s.alerts, a)
	return nil
}

func TestH5_CSRFAndHeaders(t *testing.T) {
	h := websec.SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !websec.VerifyCSRF(r) {
			http.Error(w, "csrf rejected", http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	// Missing CSRF rejected + strict headers present
	req1 := httptest.NewRequest(http.MethodPost, "/api/v1/policy/mode", strings.NewReader(`{}`))
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on missing CSRF, got %d", rec1.Code)
	}
	if rec1.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY")
	}
	if !strings.Contains(rec1.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing CSP frame-ancestors 'none'")
	}

	// Forged mismatched CSRF rejected
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/policy/mode", strings.NewReader(`{}`))
	req2.AddCookie(&http.Cookie{Name: "csrf_token", Value: "good-token"})
	req2.Header.Set("X-CSRF-Token", "evil-token")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on forged CSRF, got %d", rec2.Code)
	}

	// Valid double-submit CSRF passes + strict cookie helper
	req3 := httptest.NewRequest(http.MethodPost, "/api/v1/policy/mode", strings.NewReader(`{}`))
	req3.AddCookie(&http.Cookie{Name: "csrf_token", Value: "good-token-123456"})
	req3.Header.Set("X-CSRF-Token", "good-token-123456")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid CSRF, got %d", rec3.Code)
	}

	reqHTTPS := httptest.NewRequest(http.MethodGet, "/", nil)
	reqHTTPS.Header.Set("X-Forwarded-Proto", "https")
	c := websec.NewStrictCookie("fw_session", "val", reqHTTPS, false)
	if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie lacks HttpOnly/Secure/SameSite=Strict: %+v", c)
	}
}

func TestH5_UnsignedPolicyRejectedAndDowngradeWebhook(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := policy.LoadFile("../../../policy/default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	store := policy.NewStore(p1)
	sink := &sinkNotifier{}
	verifier := auth.NewStepUpVerifier(auth.StepUpConfig{
		Env:           "development",
		AllowStub:     true,
		DevPassphrase: "dev-stepup-secret-value-1234",
	})
	mgr, err := websec.NewSignedPolicyManager(store, priv, pub, verifier, sink)
	if err != nil {
		t.Fatal(err)
	}

	// Unsigned / tampered policy revision MUST be rejected
	pBad := *p1
	pBad.Mode = policy.ModeShadow
	unsignedRev := websec.SignedRevision{Version: 2, Policy: &pBad, Signature: ""}
	if err := mgr.ApplySignedRevision(context.Background(), unsignedRev, "dev-stepup-secret-value-1234", "debug"); err == nil {
		t.Fatal("expected unsigned policy revision rejected")
	}

	// Tier-0 downgrade (ENFORCE -> SHADOW) without reason or step-up MUST fail
	if err := mgr.UpdateMode(context.Background(), policy.ModeShadow, "", "missing stepup", "admin"); err == nil {
		t.Fatal("expected Tier-0 downgrade without step-up rejected")
	}
	if err := mgr.UpdateMode(context.Background(), policy.ModeShadow, "dev-stepup-secret-value-1234", "", "admin"); err == nil {
		t.Fatal("expected Tier-0 downgrade without reason rejected")
	}

	// Valid Tier-0 downgrade succeeds, records signed revision, fires out-of-band webhook, and supports rollback
	if err := mgr.UpdateMode(context.Background(), policy.ModeShadow, "dev-stepup-secret-value-1234", "Investigating FP", "admin"); err != nil {
		t.Fatalf("expected valid Tier-0 downgrade to succeed, got %v", err)
	}
	if len(sink.alerts) != 1 || sink.alerts[0].ToMode != policy.ModeShadow {
		t.Fatalf("expected immediate downgrade webhook alert, got %+v", sink.alerts)
	}
	if err := mgr.Rollback(context.Background(), 1, "dev-stepup-secret-value-1234", "Restore ENFORCE"); err != nil {
		t.Fatalf("rollback failed: %v", err)
	}
	if store.Get().Mode != policy.ModeEnforce {
		t.Fatalf("expected rollback to restore ENFORCE, got %s", store.Get().Mode)
	}
}
