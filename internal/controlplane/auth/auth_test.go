package auth_test

import (
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/auth"
)

func TestH5_StubStepUpDisabledByDefaultAndRefusesProd(t *testing.T) {
	// 1. Disabled by default: even with a dev passphrase string, AllowStub=false rejects verification
	vDefault := auth.NewStepUpVerifier(auth.StepUpConfig{
		Env:           "development",
		AllowStub:     false,
		DevPassphrase: "dev-stepup-secret-value-1234",
	})
	if vDefault.StubEnabled() {
		t.Fatal("stub step-up must be disabled by default")
	}
	if err := vDefault.VerifyStepUp("dev-stepup-secret-value-1234"); err == nil {
		t.Fatal("expected disabled stub step-up to reject")
	}

	// 2. Startup MUST refuse when FIREWALL_ENV=production AND AllowStub=true (Amendment 3)
	vProdStub := auth.NewStepUpVerifier(auth.StepUpConfig{
		Env:           "production",
		AllowStub:     true,
		DevPassphrase: "dev-stepup-secret-value-1234",
	})
	if err := vProdStub.ValidateStartup(); err == nil {
		t.Fatal("expected server startup refusal when stub step-up enabled in production mode")
	}

	// 3. Production with AllowStub=false starts cleanly
	vProdSafe := auth.NewStepUpVerifier(auth.StepUpConfig{
		Env:       "production",
		AllowStub: false,
	})
	if err := vProdSafe.ValidateStartup(); err != nil {
		t.Fatalf("expected production with stub disabled to pass startup check, got %v", err)
	}
}

func TestX2_AudienceAndPassthroughReject(t *testing.T) {
	// OAuth token passthrough forbidden
	if err := auth.ValidateMCPToken(auth.MCPTokenClaims{
		Subject:     "user-1",
		Audience:    "mcp://docs-server",
		Passthrough: true,
	}, "mcp://docs-server"); err == nil {
		t.Fatal("expected OAuth token passthrough to be rejected")
	}

	// Wrong audience rejected
	if err := auth.ValidateMCPToken(auth.MCPTokenClaims{
		Subject:  "user-1",
		Audience: "https://api.other-service.example",
	}, "mcp://docs-server"); err == nil {
		t.Fatal("expected mismatched audience token rejected")
	}

	// Matching audience passes & virtual key hashed (never stored plaintext)
	if err := auth.ValidateMCPToken(auth.MCPTokenClaims{
		Subject:  "user-1",
		Audience: "mcp://docs-server",
	}, "mcp://docs-server"); err != nil {
		t.Fatalf("expected valid audience token accepted, got %v", err)
	}

	hashed := auth.HashVirtualKey("vk_test_1234567890")
	if hashed == "vk_test_1234567890" || len(hashed) != 64 {
		t.Fatalf("expected SHA-256 hashed virtual key, got %q", hashed)
	}
}
