// Package auth implements the H5 Step-Up interface (with disabled-by-default WebAuthn STUB)
// and X2 MCP token audience / non-passthrough validation.
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
)

var (
	// ErrStubStepUpForbiddenInProd is returned when FIREWALL_ALLOW_STUB_STEPUP=true in production mode.
	ErrStubStepUpForbiddenInProd = errors.New("auth: STUB step-up fallback cannot be enabled when FIREWALL_ENV=production")
	// ErrStepUpDisabled indicates no MFA/WebAuthn provider is enabled and STUB fallback is off.
	ErrStepUpDisabled = errors.New("auth: step-up verification disabled (WebAuthn STUB is off by default; Phase 2 WebAuthn Deferred)")
	// ErrStepUpInvalid indicates a failed step-up assertion or passphrase.
	ErrStepUpInvalid = errors.New("auth: invalid step-up credential")
)

// StepUpVerifier validates Tier-0 MFA/WebAuthn step-up challenges.
type StepUpVerifier interface {
	VerifyStepUp(credential string) error
	StubEnabled() bool
	ValidateStartup() error
}

// StepUpConfig controls the Phase 1 WebAuthn STUB step-up fallback (Amendment 3).
type StepUpConfig struct {
	Env           string // development | staging | production
	AllowStub     bool   // MUST be false by default; explicit FIREWALL_ALLOW_STUB_STEPUP=true opt-in
	DevPassphrase string
}

// StubVerifier implements StepUpVerifier with strict opt-in and production startup refusal.
type StubVerifier struct {
	cfg StepUpConfig
}

// NewStepUpVerifier creates a StepUpVerifier from configuration.
func NewStepUpVerifier(cfg StepUpConfig) *StubVerifier {
	cfg.Env = strings.ToLower(strings.TrimSpace(cfg.Env))
	if cfg.Env == "" {
		cfg.Env = "development"
	}
	return &StubVerifier{cfg: cfg}
}

// StubEnabled reports whether the dev STUB step-up mode is active (drives permanent UI banner).
func (v *StubVerifier) StubEnabled() bool {
	return v.cfg.AllowStub
}

// ValidateStartup refuses server startup if the STUB step-up is enabled in production mode.
func (v *StubVerifier) ValidateStartup() error {
	if v.cfg.Env == "production" && v.cfg.AllowStub {
		return ErrStubStepUpForbiddenInProd
	}
	return nil
}

// VerifyStepUp checks the step-up credential. Disabled unless AllowStub=true in non-production.
func (v *StubVerifier) VerifyStepUp(credential string) error {
	if v.cfg.Env == "production" && v.cfg.AllowStub {
		return ErrStubStepUpForbiddenInProd
	}
	if !v.cfg.AllowStub {
		return ErrStepUpDisabled
	}
	expected := strings.TrimSpace(v.cfg.DevPassphrase)
	if len(expected) < 12 || expected == "changeme" {
		return ErrStepUpDisabled
	}
	gotHash := sha256.Sum256([]byte(strings.TrimSpace(credential)))
	wantHash := sha256.Sum256([]byte(expected))
	if subtle.ConstantTimeCompare(gotHash[:], wantHash[:]) != 1 {
		return ErrStepUpInvalid
	}
	return nil
}

// MCPTokenClaims represents validated claims for an inbound MCP auth token (X2).
type MCPTokenClaims struct {
	Subject     string `json:"sub"`
	Audience    string `json:"aud"`
	Passthrough bool   `json:"passthrough"`
}

// ValidateMCPToken enforces X2: forbids OAuth token passthrough and validates exact token audience.
func ValidateMCPToken(claims MCPTokenClaims, expectedAudience string) error {
	if claims.Passthrough {
		return errors.New("auth: X2 OAuth token passthrough is forbidden")
	}
	if claims.Subject == "" || expectedAudience == "" || claims.Audience != expectedAudience {
		return errors.New("auth: X2 token audience mismatch or missing subject")
	}
	return nil
}

// HashVirtualKey hashes a virtual API key via SHA-256 for show-once non-plaintext storage (X2).
func HashVirtualKey(rawKey string) string {
	sum := sha256.Sum256([]byte(rawKey))
	return hex.EncodeToString(sum[:])
}
