// Package hitl implements H5 HMAC-SHA256 HITL tokens over canonical JSON with TTL and atomic single-use.
package hitl

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/writegate"
)

// CanonicalPayload uses strict RFC 8785 JCS key order (alphabetical) for unambiguous signing.
type CanonicalPayload struct {
	ExactArguments string `json:"exact_arguments"`
	ExpiresAt      int64  `json:"expires_at"`
	Nonce          string `json:"nonce"`
	PolicyVersion  string `json:"policy_version"`
	SessionID      string `json:"session_id"`
	ToolName       string `json:"tool_name"`
}

// IssuedToken returns the signed token and metadata for UI countdown display.
type IssuedToken struct {
	Token     string    `json:"token"`
	ArgsHash  string    `json:"args_hash"`
	ExpiresAt time.Time `json:"expires_at"`
	TTLSec    int       `json:"ttl_seconds"`
}

// Manager issues and atomically consumes single-use HMAC-SHA256 HITL approval tokens.
type Manager struct {
	hmacKey       []byte
	ttl           time.Duration
	clock         func() time.Time
	policyVersion string

	mu     sync.Mutex
	active map[string]time.Time // nonce -> expiresAt
}

// NewManager constructs an HITL token manager with TTL clamped to [120s, 300s] per H5.
func NewManager(hmacKey []byte, ttl time.Duration, clock func() time.Time) (*Manager, error) {
	if len(hmacKey) < 32 {
		return nil, errors.New("hitl: HMAC key must be at least 32 bytes")
	}
	if ttl < 120*time.Second || ttl > 300*time.Second {
		ttl = 180 * time.Second
	}
	if clock == nil {
		clock = time.Now
	}
	k := make([]byte, len(hmacKey))
	copy(k, hmacKey)
	return &Manager{
		hmacKey:       k,
		ttl:           ttl,
		clock:         clock,
		policyVersion: "1.0",
		active:        make(map[string]time.Time),
	}, nil
}

// SetPolicyVersion updates the active policy version bound into newly verified tokens.
func (m *Manager) SetPolicyVersion(v string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policyVersion = v
}

// Issue creates a single-use HMAC-SHA256 HITL token bound to exact canonicalized arguments.
func (m *Manager) Issue(sessionID, toolName, rawArgs, policyVersion string) (IssuedToken, error) {
	canon, argsHash, err := writegate.CanonicalizeJSON([]byte(rawArgs))
	if err != nil {
		return IssuedToken{}, fmt.Errorf("hitl: canonicalize args: %w", err)
	}
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return IssuedToken{}, err
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	now := m.clock().UTC()
	exp := now.Add(m.ttl)

	payload := CanonicalPayload{
		ExactArguments: canon,
		ExpiresAt:      exp.Unix(),
		Nonce:          nonce,
		PolicyVersion:  policyVersion,
		SessionID:      sessionID,
		ToolName:       toolName,
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return IssuedToken{}, err
	}
	sig := m.sign(rawPayload)
	token := base64.RawURLEncoding.EncodeToString(rawPayload) + "." + hex.EncodeToString(sig)

	m.mu.Lock()
	m.evictExpiredLocked(now)
	m.active[nonce] = exp
	m.mu.Unlock()

	return IssuedToken{
		Token:     token,
		ArgsHash:  argsHash,
		ExpiresAt: exp,
		TTLSec:    int(m.ttl.Seconds()),
	}, nil
}

// VerifyAndConsume implements writegate.HITLVerifier using the manager's current policyVersion.
func (m *Manager) VerifyAndConsume(sessionID, toolName, canonicalArgs, token string) error {
	m.mu.Lock()
	pv := m.policyVersion
	m.mu.Unlock()
	return m.VerifyAndConsumeWithVersion(sessionID, toolName, canonicalArgs, pv, token)
}

// VerifyAndConsumeWithVersion validates HMAC, expiry, exact fields, and atomically deletes the nonce.
func (m *Manager) VerifyAndConsumeWithVersion(sessionID, toolName, rawArgs, policyVersion, token string) error {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return errors.New("hitl: malformed token")
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("hitl: invalid token payload encoding")
	}
	gotSig, err := hex.DecodeString(parts[1])
	if err != nil {
		return errors.New("hitl: invalid token signature hex")
	}
	expectedSig := m.sign(rawPayload)
	if !hmac.Equal(gotSig, expectedSig) {
		return errors.New("hitl: token signature verification failed")
	}

	var p CanonicalPayload
	if err := json.Unmarshal(rawPayload, &p); err != nil {
		return errors.New("hitl: invalid canonical payload JSON")
	}

	canonArgs, _, err := writegate.CanonicalizeJSON([]byte(rawArgs))
	if err != nil {
		return err
	}

	if p.SessionID != sessionID || p.ToolName != toolName || p.ExactArguments != canonArgs || p.PolicyVersion != policyVersion {
		return errors.New("hitl: token binding mismatch (session, tool, arguments, or policy version)")
	}

	now := m.clock().UTC()
	if now.Unix() > p.ExpiresAt {
		return errors.New("hitl: token expired")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictExpiredLocked(now)
	exp, ok := m.active[p.Nonce]
	if !ok || now.After(exp) {
		return errors.New("hitl: token already consumed, unknown, or expired")
	}
	delete(m.active, p.Nonce)
	return nil
}

func (m *Manager) sign(payload []byte) []byte {
	mac := hmac.New(sha256.New, m.hmacKey)
	mac.Write(payload)
	return mac.Sum(nil)
}

func (m *Manager) evictExpiredLocked(now time.Time) {
	for nonce, exp := range m.active {
		if now.After(exp) {
			delete(m.active, nonce)
		}
	}
}
