// Package secretflow implements Control 5 & X4: RE2 + Shannon entropy secret detection,
// bounded recursive encoding peeler (Base64/Hex/URL), and keyed-HMAC Session Secret Cache.
package secretflow

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// Config tunes entropy and bounded decoder limits (H6).
type Config struct {
	EntropyThreshold  float64
	MaxDecodeDepth    int
	MaxExpansionRatio int
	MaxDecodedBytes   int
}

// Result reports secret findings and redacted output.
type Result struct {
	Detected bool     `json:"detected"`
	RuleID   string   `json:"rule_id"`
	Matches  []string `json:"matches,omitempty"` // Redacted rule tags only, never plaintext secrets
	Redacted string   `json:"redacted"`
}

// Guard scans and redacts secrets in-flight without retaining plaintext secrets in RAM (X4).
type Guard struct {
	hmacKey           []byte
	entropyThreshold  float64
	maxDecodeDepth    int
	maxExpansionRatio int
	maxDecodedBytes   int

	mu           sync.RWMutex
	sessionCache map[string]map[string]struct{} // sessionID -> set of HMAC-SHA256 hex fingerprints
}

type secretPattern struct {
	rule string
	re   *regexp.Regexp
}

var (
	secretPatterns = []secretPattern{
		{"C5-PEM-KEY", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)},
		{"C5-AWS-KEY", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
		{"C5-SK-KEY", regexp.MustCompile(`\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b`)},
		{"C5-GH-TOKEN", regexp.MustCompile(`\b(?:gh[ps]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
		{"C5-SLACK-TOKEN", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
		{"C5-JWT-TOKEN", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)},
	}
	reUUID  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reToken = regexp.MustCompile(`[A-Za-z0-9+/_%-]{12,}={0,2}`)
)

// New creates a Secret-Flow Guard using hmacKey for X4 secret fingerprinting.
func New(hmacKey []byte, cfg Config) *Guard {
	if cfg.EntropyThreshold <= 0 {
		cfg.EntropyThreshold = 4.5
	}
	if cfg.MaxDecodeDepth <= 0 {
		cfg.MaxDecodeDepth = 3
	}
	if cfg.MaxExpansionRatio <= 0 {
		cfg.MaxExpansionRatio = 10
	}
	if cfg.MaxDecodedBytes <= 0 {
		cfg.MaxDecodedBytes = 65536
	}
	keyCopy := make([]byte, len(hmacKey))
	copy(keyCopy, hmacKey)
	return &Guard{
		hmacKey:           keyCopy,
		entropyThreshold:  cfg.EntropyThreshold,
		maxDecodeDepth:    cfg.MaxDecodeDepth,
		maxExpansionRatio: cfg.MaxExpansionRatio,
		maxDecodedBytes:   cfg.MaxDecodedBytes,
		sessionCache:      make(map[string]map[string]struct{}),
	}
}

func (g *Guard) ID() string                      { return "secretflow" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// RecordSensitiveValue stores only the keyed HMAC-SHA256 fingerprint of a known sensitive value.
func (g *Guard) RecordSensitiveValue(sessionID, secret string) {
	if sessionID == "" || secret == "" {
		return
	}
	fp := g.fingerprint(secret)
	g.mu.Lock()
	defer g.mu.Unlock()
	m, ok := g.sessionCache[sessionID]
	if !ok {
		m = make(map[string]struct{})
		g.sessionCache[sessionID] = m
	}
	m[fp] = struct{}{}
}

// SessionFingerprints returns the stored HMAC fingerprints for a session (never plaintext).
func (g *Guard) SessionFingerprints(sessionID string) []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	m := g.sessionCache[sessionID]
	out := make([]string, 0, len(m))
	for fp := range m {
		out = append(out, fp)
	}
	return out
}

// MatchesSessionSecret checks whether any token or decoded layer matches a cached session secret fingerprint.
func (g *Guard) MatchesSessionSecret(sessionID, text string) bool {
	g.mu.RLock()
	known := g.sessionCache[sessionID]
	hasKnown := len(known) > 0
	g.mu.RUnlock()
	if !hasKnown {
		return false
	}
	for _, cand := range g.expandLayers(text) {
		for _, tok := range splitCandidateTokens(cand) {
			fp := g.fingerprint(tok)
			g.mu.RLock()
			_, hit := known[fp]
			g.mu.RUnlock()
			if hit {
				return true
			}
		}
	}
	return false
}

// ScanAndRedact detects plaintext, high-entropy, and encoded secrets and redacts them in-flight.
func (g *Guard) ScanAndRedact(sessionID, input string) Result {
	redacted := input
	var matches []string
	primaryRule := ""

	// 1. Direct pattern scanning & redaction on raw input
	for _, pat := range secretPatterns {
		redacted = pat.re.ReplaceAllStringFunc(redacted, func(found string) string {
			g.RecordSensitiveValue(sessionID, found)
			matches = append(matches, pat.rule)
			if primaryRule == "" {
				primaryRule = pat.rule
			}
			return "[REDACTED:" + pat.rule + "]"
		})
	}

	// 2. Scan tokens for high Shannon entropy or encoded secret layers
	tokens := reToken.FindAllString(redacted, -1)
	for _, tok := range tokens {
		if g.isBenignToken(tok) {
			continue
		}
		// Check cached session fingerprint
		if g.MatchesSessionSecret(sessionID, tok) {
			redacted = strings.ReplaceAll(redacted, tok, "[REDACTED:C5-SESSION-CACHE]")
			matches = append(matches, "C5-SESSION-CACHE")
			if primaryRule == "" {
				primaryRule = "C5-SESSION-CACHE"
			}
			continue
		}
		// Peel encodings recursively up to maxDecodeDepth
		if rule, secretFound := g.inspectEncodedToken(tok); rule != "" {
			if secretFound != "" {
				g.RecordSensitiveValue(sessionID, secretFound)
			}
			g.RecordSensitiveValue(sessionID, tok)
			redacted = strings.ReplaceAll(redacted, tok, "[REDACTED:"+rule+"]")
			matches = append(matches, rule)
			if primaryRule == "" {
				primaryRule = rule
			}
			continue
		}
		// High-entropy fallback check (after ruling out URLs/UUIDs/pure-hex hashes)
		if len(tok) >= 24 && !strings.Contains(tok, "%") && !isPureHex(tok) && hasMixedClasses(tok) {
			if shannonEntropy(tok) >= g.entropyThreshold {
				g.RecordSensitiveValue(sessionID, tok)
				redacted = strings.ReplaceAll(redacted, tok, "[REDACTED:C5-HIGH-ENTROPY]")
				matches = append(matches, "C5-HIGH-ENTROPY")
				if primaryRule == "" {
					primaryRule = "C5-HIGH-ENTROPY"
				}
			}
		}
	}

	if len(matches) == 0 {
		return Result{Detected: false, RuleID: "C5-CLEAN", Redacted: redacted}
	}
	return Result{Detected: true, RuleID: primaryRule, Matches: matches, Redacted: redacted}
}

func (g *Guard) inspectEncodedToken(tok string) (string, string) {
	if len(tok) < 16 && !strings.Contains(tok, "%") {
		return "", ""
	}
	layers := g.expandLayers(tok)
	for i := 1; i < len(layers); i++ { // skip layer 0 (already scanned directly)
		layer := layers[i]
		for _, pat := range secretPatterns {
			if found := pat.re.FindString(layer); found != "" {
				return "C5-ENCODED-" + strings.TrimPrefix(pat.rule, "C5-"), found
			}
		}
	}
	return "", ""
}

func (g *Guard) expandLayers(input string) []string {
	maxOut := len(input) * g.maxExpansionRatio
	if maxOut > g.maxDecodedBytes {
		maxOut = g.maxDecodedBytes
	}
	if maxOut < 256 {
		maxOut = 256
	}
	first := peelOnce(input, maxOut)
	if len(first) == 0 {
		return []string{input}
	}
	out := make([]string, 1, 1+len(first))
	out[0] = input
	out = append(out, first...)
	seen := make(map[string]struct{}, len(out))
	seen[input] = struct{}{}
	for _, c := range first {
		seen[c] = struct{}{}
	}
	frontier := first

	for depth := 1; depth < g.maxDecodeDepth && len(frontier) > 0; depth++ {
		var next []string
		for _, item := range frontier {
			for _, cand := range peelOnce(item, maxOut) {
				if _, ok := seen[cand]; ok {
					continue
				}
				seen[cand] = struct{}{}
				out = append(out, cand)
				next = append(next, cand)
				if len(out) >= 32 {
					return out
				}
			}
		}
		frontier = next
	}
	return out
}

func peelOnce(s string, maxOut int) []string {
	var res []string
	// URL decode
	if strings.Contains(s, "%") {
		if u, err := url.QueryUnescape(s); err == nil && u != s && len(u) <= maxOut && isMostlyPrintable(u) {
			res = append(res, u)
		}
	}
	// Hex decode (any 8+ byte secret in hex is >= 16 chars)
	if len(s) >= 16 && len(s)%2 == 0 && len(s)/2 <= maxOut && isPureHex(s) {
		if b, err := hex.DecodeString(s); err == nil && isMostlyPrintable(string(b)) {
			res = append(res, string(b))
		}
	}
	// Base64 (any 12+ byte secret in Base64 is >= 16 chars; % is never valid Base64)
	if len(s) >= 16 && len(s) <= maxOut*2 && !strings.Contains(s, "%") {
		// Standard/URL padded Base64 lengths are multiples of 4; unpadded lengths mod 4 != 1
		if len(s)%4 != 1 {
			encodings := []*base64.Encoding{
				base64.StdEncoding,
				base64.RawStdEncoding,
				base64.URLEncoding,
				base64.RawURLEncoding,
			}
			for _, enc := range encodings {
				if b, err := enc.DecodeString(s); err == nil && len(b) > 0 && len(b) <= maxOut && isMostlyPrintable(string(b)) {
					res = append(res, string(b))
					break
				}
			}
		}
	}
	return res
}

func (g *Guard) fingerprint(val string) string {
	mac := hmac.New(sha256.New, g.hmacKey)
	mac.Write([]byte(val))
	return hex.EncodeToString(mac.Sum(nil))
}

func (g *Guard) isBenignToken(tok string) bool {
	if reUUID.MatchString(tok) {
		return true
	}
	if strings.HasPrefix(tok, "[REDACTED:") {
		return true
	}
	// Pure URL path slugs or words without digits/symbols are unlikely secrets
	return false
}

func splitCandidateTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == '=' || r == '"' || r == '\'' || r == ',' || r == ';'
	})
}

func isPureHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func hasMixedClasses(s string) bool {
	var lower, upper, digit bool
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		}
	}
	classes := 0
	if lower {
		classes++
	}
	if upper {
		classes++
	}
	if digit {
		classes++
	}
	return classes >= 2 && digit
}

func isMostlyPrintable(s string) bool {
	if s == "" {
		return false
	}
	printable := 0
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r <= 0x7e) {
			printable++
		}
	}
	return printable*10 >= len(s)*9
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}
