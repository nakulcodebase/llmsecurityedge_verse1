// Package ledger implements E1: ZDR-compliant RAM-only transcript digest ledger with chained HMAC turn MACs.
package ledger

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// Message represents a client-supplied conversation history item to verify.
type Message struct {
	Role               string `json:"role"`
	Content            string `json:"content"`
	ClientTaintedClaim bool   `json:"tainted,omitempty"` // Untrusted client claim, ignored by authoritative ledger
}

// TurnDigest holds ZDR-safe metadata only (never raw message content).
type TurnDigest struct {
	Seq           int    `json:"seq"`
	Role          string `json:"role"`
	ContentSHA256 string `json:"content_sha256"`
	Untrusted     bool   `json:"untrusted"`
	TurnMAC       string `json:"turn_mac"`
}

// VerifyResult reports E1 transcript integrity verification outcome.
type VerifyResult struct {
	Rejected         bool   `json:"rejected"`
	HistoryUntrusted bool   `json:"history_untrusted"`
	RuleID           string `json:"rule_id"`
	Reason           string `json:"reason,omitempty"`
}

type sessionRecord struct {
	turns     []TurnDigest
	tainted   bool
	lastMAC   string
	expiresAt time.Time
}

// Ledger tracks authoritative per-session turn digests in volatile memory with sliding TTL.
type Ledger struct {
	macKey []byte
	ttl    time.Duration
	clock  func() time.Time

	mu       sync.Mutex
	sessions map[string]*sessionRecord
}

// New constructs a RAM-only transcript digest ledger.
func New(macKey []byte, ttl time.Duration, clock func() time.Time) *Ledger {
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if clock == nil {
		clock = time.Now
	}
	k := make([]byte, len(macKey))
	copy(k, macKey)
	return &Ledger{
		macKey:   k,
		ttl:      ttl,
		clock:    clock,
		sessions: make(map[string]*sessionRecord),
	}
}

func (l *Ledger) ID() string                      { return "transcript_ledger" }
func (l *Ledger) Category() registry.Category     { return registry.CategorySecurity }
func (l *Ledger) Criticality() registry.Criticality { return registry.FailClosed }
func (l *Ledger) Timeout() time.Duration          { return 5 * time.Millisecond }
func (l *Ledger) Check(_ context.Context) error   { return nil }

// RecordTurn hashes the turn content (discarding raw payload), chains its HMAC, and returns (turnMAC, sessionTainted).
func (l *Ledger) RecordTurn(sessionID, role, content string, untrusted bool) (string, bool) {
	now := l.clock().UTC()
	contentHash := sha256Hex(content)

	l.mu.Lock()
	defer l.mu.Unlock()
	l.evictExpiredLocked(now)

	sr, ok := l.sessions[sessionID]
	if !ok {
		sr = &sessionRecord{lastMAC: "genesis"}
		l.sessions[sessionID] = sr
	}
	seq := len(sr.turns) + 1
	if untrusted {
		sr.tainted = true
	}
	mac := l.computeTurnMAC(sessionID, seq, role, contentHash, untrusted, sr.lastMAC)
	sr.turns = append(sr.turns, TurnDigest{
		Seq:           seq,
		Role:          role,
		ContentSHA256: contentHash,
		Untrusted:     untrusted,
		TurnMAC:       mac,
	})
	sr.lastMAC = mac
	sr.expiresAt = now.Add(l.ttl)
	return mac, sr.tainted
}

// VerifyHistory checks client-echoed messages[] against the authoritative RAM ledger.
// Per DEC-08, if history is missing or expired from RAM, it is treated as UNTRUSTED/TAINTED rather than rejected.
func (l *Ledger) VerifyHistory(sessionID string, history []Message, clientTurnMAC string) VerifyResult {
	now := l.clock().UTC()

	l.mu.Lock()
	l.evictExpiredLocked(now)
	sr, ok := l.sessions[sessionID]
	if !ok {
		l.mu.Unlock()
		return VerifyResult{
			Rejected:         false,
			HistoryUntrusted: true,
			RuleID:           "E1-EXPIRED-TREATED-UNTRUSTED",
			Reason:           "session history missing or expired in RAM ledger; marked untrusted",
		}
	}
	turnsCopy := make([]TurnDigest, len(sr.turns))
	copy(turnsCopy, sr.turns)
	lastMAC := sr.lastMAC
	tainted := sr.tainted
	sr.expiresAt = now.Add(l.ttl)
	l.mu.Unlock()

	if !hmacEqualHex(clientTurnMAC, lastMAC) {
		return VerifyResult{
			Rejected:         true,
			HistoryUntrusted: true,
			RuleID:           "E1-MAC-MISMATCH",
			Reason:           "session turn MAC missing, tampered, or replayed",
		}
	}

	if len(history) != len(turnsCopy) {
		return VerifyResult{
			Rejected:         true,
			HistoryUntrusted: true,
			RuleID:           "E1-TRANSCRIPT-SPOOF",
			Reason:           fmt.Sprintf("history length mismatch: client=%d ledger=%d", len(history), len(turnsCopy)),
		}
	}

	for i, msg := range history {
		expected := turnsCopy[i]
		if msg.Role != expected.Role || sha256Hex(msg.Content) != expected.ContentSHA256 {
			return VerifyResult{
				Rejected:         true,
				HistoryUntrusted: true,
				RuleID:           "E1-TRANSCRIPT-SPOOF",
				Reason:           fmt.Sprintf("history turn %d mismatch against authoritative ledger", i+1),
			}
		}
	}

	return VerifyResult{
		Rejected:         false,
		HistoryUntrusted: tainted,
		RuleID:           "E1-VERIFIED",
	}
}

func (l *Ledger) evictExpiredLocked(now time.Time) {
	for id, sr := range l.sessions {
		if !now.Before(sr.expiresAt) {
			delete(l.sessions, id)
		}
	}
}

func (l *Ledger) computeTurnMAC(sessionID string, seq int, role, contentHash string, untrusted bool, prevMAC string) string {
	h := hmac.New(sha256.New, l.macKey)
	h.Write([]byte(fmt.Sprintf("%d:%s|%d|%d:%s|%s|%t|%s",
		len(sessionID), sessionID, seq, len(role), role, contentHash, untrusted, prevMAC)))
	return hex.EncodeToString(h.Sum(nil))
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hmacEqualHex(a, b string) bool {
	ab, errA := hex.DecodeString(a)
	bb, errB := hex.DecodeString(b)
	if errA != nil || errB != nil || len(ab) == 0 || len(ab) != len(bb) {
		return false
	}
	return hmac.Equal(ab, bb)
}
