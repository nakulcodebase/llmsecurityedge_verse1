// Package websec implements H5 control-plane web protections: anti-CSRF, framing/CSP headers,
// strict cookies, ed25519 signed policy revisions with rollback, and Tier-0 downgrade alerts.
package websec

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/auth"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
)

// SecurityHeadersMiddleware attaches clickjacking, MIME-sniff, and exfiltration CSP headers.
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// VerifyCSRF checks double-submit X-CSRF-Token header against csrf_token cookie in constant time.
func VerifyCSRF(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	c, err := r.Cookie("csrf_token")
	if err != nil || len(c.Value) < 8 {
		return false
	}
	hdr := r.Header.Get("X-CSRF-Token")
	if len(hdr) != len(c.Value) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hdr), []byte(c.Value)) == 1
}

// NewStrictCookie creates an HttpOnly + SameSite=Strict cookie with Secure set on HTTPS/Cloud Run TLS.
func NewStrictCookie(name, value string, r *http.Request, prod bool) *http.Cookie {
	isHTTPS := prod || (r != nil && (r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")))
	return &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
	}
}

// SignedRevision is an immutable, ed25519-signed policy revision entry.
type SignedRevision struct {
	Version   int            `json:"version"`
	CreatedAt time.Time      `json:"created_at"`
	Actor     string         `json:"actor"`
	Reason    string         `json:"reason"`
	Policy    *policy.Policy `json:"policy"`
	Signature string         `json:"signature"`
}

// DowngradeAlert is sent immediately out-of-band when enforcement downgrades ENFORCE -> SHADOW.
type DowngradeAlert struct {
	Revision  int         `json:"revision"`
	FromMode  policy.Mode `json:"from_mode"`
	ToMode    policy.Mode `json:"to_mode"`
	Actor     string      `json:"actor"`
	Reason    string      `json:"reason"`
	Timestamp time.Time   `json:"timestamp"`
}

// DowngradeNotifier delivers out-of-band Tier-0 downgrade alerts.
type DowngradeNotifier interface {
	NotifyDowngrade(ctx context.Context, alert DowngradeAlert) error
}

// SignedPolicyManager manages ed25519-signed policy revisions, step-up gating, and rollback.
type SignedPolicyManager struct {
	store    *policy.Store
	priv     ed25519.PrivateKey
	pub      ed25519.PublicKey
	stepUp   auth.StepUpVerifier
	notifier DowngradeNotifier

	mu        sync.RWMutex
	revisions []SignedRevision
}

// NewSignedPolicyManager initializes revision 1 from the store's initial policy.
func NewSignedPolicyManager(store *policy.Store, priv ed25519.PrivateKey, pub ed25519.PublicKey, stepUp auth.StepUpVerifier, notifier DowngradeNotifier) (*SignedPolicyManager, error) {
	if store == nil || len(priv) != ed25519.PrivateKeySize || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("websec: invalid policy manager arguments")
	}
	mgr := &SignedPolicyManager{
		store:    store,
		priv:     priv,
		pub:      pub,
		stepUp:   stepUp,
		notifier: notifier,
	}
	rev1, err := mgr.signRevisionLocked(1, "system-bootstrap", "Initial policy baseline", store.Get())
	if err != nil {
		return nil, err
	}
	mgr.revisions = append(mgr.revisions, rev1)
	return mgr, nil
}

// History returns all signed policy revisions.
func (m *SignedPolicyManager) History() []SignedRevision {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]SignedRevision, len(m.revisions))
	copy(out, m.revisions)
	return out
}

// ApplySignedRevision verifies the ed25519 signature + step-up credential and activates the revision.
func (m *SignedPolicyManager) ApplySignedRevision(ctx context.Context, rev SignedRevision, stepUpCred, reason string) error {
	if err := m.verifyRevisionSignature(rev); err != nil {
		return err
	}
	if err := rev.Policy.Validate(); err != nil {
		return err
	}
	prevMode := m.store.Get().Mode
	if rev.Policy.Mode == policy.ModeShadow && prevMode == policy.ModeEnforce {
		if err := m.requireTier0(stepUpCred, reason); err != nil {
			return err
		}
	}
	if err := m.store.Swap(rev.Policy); err != nil {
		return err
	}
	m.mu.Lock()
	m.revisions = append(m.revisions, rev)
	m.mu.Unlock()

	if prevMode == policy.ModeEnforce && rev.Policy.Mode == policy.ModeShadow && m.notifier != nil {
		_ = m.notifier.NotifyDowngrade(ctx, DowngradeAlert{
			Revision:  rev.Version,
			FromMode:  prevMode,
			ToMode:    rev.Policy.Mode,
			Actor:     rev.Actor,
			Reason:    reason,
			Timestamp: time.Now().UTC(),
		})
	}
	return nil
}

// UpdateMode switches ENFORCE <-> SHADOW, requiring Step-Up + Reason on ENFORCE -> SHADOW downgrade.
func (m *SignedPolicyManager) UpdateMode(ctx context.Context, target policy.Mode, stepUpCred, reason, actor string) error {
	cur := m.store.Get()
	if cur.Mode == policy.ModeEnforce && target == policy.ModeShadow {
		if err := m.requireTier0(stepUpCred, reason); err != nil {
			return err
		}
	}
	next := *cur
	next.Mode = target

	m.mu.Lock()
	ver := len(m.revisions) + 1
	rev, err := m.signRevisionLocked(ver, actor, reason, &next)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	return m.ApplySignedRevision(ctx, rev, stepUpCred, reason)
}

// Rollback verifies and activates a previous signed policy revision by version number.
func (m *SignedPolicyManager) Rollback(ctx context.Context, targetVersion int, stepUpCred, reason string) error {
	m.mu.RLock()
	var found *SignedRevision
	for i := range m.revisions {
		if m.revisions[i].Version == targetVersion {
			cp := m.revisions[i]
			found = &cp
			break
		}
	}
	nextVer := len(m.revisions) + 1
	m.mu.RUnlock()

	if found == nil {
		return fmt.Errorf("websec: revision %d not found", targetVersion)
	}
	if err := m.verifyRevisionSignature(*found); err != nil {
		return err
	}
	cloned := *found.Policy
	m.mu.Lock()
	rev, err := m.signRevisionLocked(nextVer, "rollback-operator", reason, &cloned)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	return m.ApplySignedRevision(ctx, rev, stepUpCred, reason)
}

func (m *SignedPolicyManager) requireTier0(stepUpCred, reason string) error {
	if strings.TrimSpace(reason) == "" {
		return errors.New("websec: Tier-0 action requires a non-empty reason")
	}
	if m.stepUp == nil {
		return errors.New("websec: step-up verifier unavailable (fail-closed)")
	}
	return m.stepUp.VerifyStepUp(stepUpCred)
}

func (m *SignedPolicyManager) signRevisionLocked(ver int, actor, reason string, p *policy.Policy) (SignedRevision, error) {
	rev := SignedRevision{
		Version:   ver,
		CreatedAt: time.Now().UTC(),
		Actor:     actor,
		Reason:    reason,
		Policy:    p,
	}
	msg, err := canonicalRevisionBytes(rev)
	if err != nil {
		return SignedRevision{}, err
	}
	rev.Signature = hex.EncodeToString(ed25519.Sign(m.priv, msg))
	return rev, nil
}

func (m *SignedPolicyManager) verifyRevisionSignature(rev SignedRevision) error {
	if rev.Policy == nil || rev.Signature == "" {
		return errors.New("websec: unsigned policy revision rejected")
	}
	sig, err := hex.DecodeString(rev.Signature)
	if err != nil {
		return errors.New("websec: malformed policy signature hex")
	}
	msg, err := canonicalRevisionBytes(rev)
	if err != nil {
		return err
	}
	if !ed25519.Verify(m.pub, msg, sig) {
		return errors.New("websec: invalid ed25519 policy signature")
	}
	return nil
}

func canonicalRevisionBytes(rev SignedRevision) ([]byte, error) {
	unsigned := struct {
		Version   int            `json:"version"`
		CreatedAt string         `json:"created_at"`
		Actor     string         `json:"actor"`
		Reason    string         `json:"reason"`
		Policy    *policy.Policy `json:"policy"`
	}{
		Version:   rev.Version,
		CreatedAt: rev.CreatedAt.UTC().Format(time.RFC3339Nano),
		Actor:     rev.Actor,
		Reason:    rev.Reason,
		Policy:    rev.Policy,
	}
	return json.Marshal(unsigned)
}
