package secretflow_test

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/secretflow"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

func testGuard() *secretflow.Guard {
	return secretflow.New([]byte("0123456789abcdef0123456789abcdef"), secretflow.Config{
		EntropyThreshold:  4.5,
		MaxDecodeDepth:    3,
		MaxExpansionRatio: 10,
	})
}

func TestSecretFlow_Peeler(t *testing.T) {
	g := testGuard()
	if g.Category() != registry.CategorySecurity || g.Criticality() != registry.FailClosed {
		t.Fatal("secretflow must declare CategorySecurity + FailClosed")
	}

	// Documented AWS example access key ID (Hard Rule 3 allow-listed fixture)
	fakeAWS := "AKIAIOSFODNN7EXAMPLE"
	b64 := base64.StdEncoding.EncodeToString([]byte(fakeAWS))
	hexed := hex.EncodeToString([]byte(fakeAWS))
	urled := url.QueryEscape(b64)

	for name, sample := range map[string]string{
		"plaintext_aws":   "token=" + fakeAWS,
		"base64_aws":      "payload=" + b64,
		"hex_aws":         "payload=" + hexed,
		"url_base64_aws":  "payload=" + urled,
		"fake_bearer_jwt": "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
	} {
		t.Run(name, func(t *testing.T) {
			res := g.ScanAndRedact("sess-1", sample)
			if !res.Detected || strings.Contains(res.Redacted, fakeAWS) {
				t.Fatalf("expected secret detected & redacted for %s, got %+v", name, res)
			}
		})
	}
}

func TestSecretFlow_EntropyBenign(t *testing.T) {
	g := testGuard()
	benign := []string{
		"Please summarize the Q3 incident response architecture and commit 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08.",
		"Request correlation ID: 550e8400-e29b-41d4-a716-446655440000 for ticket TICKET-1042.",
		"Use application/json Content-Type with https://docs.internal.example/guides/getting-started.",
	}
	for _, s := range benign {
		res := g.ScanAndRedact("sess-benign", s)
		if res.Detected {
			t.Fatalf("benign text falsely flagged as secret: %q -> %+v", s, res)
		}
	}
}

func TestX4_NoPlaintextInCache(t *testing.T) {
	g := testGuard()
	fakeSecret := "AKIAIOSFODNN7EXAMPLE"
	_ = g.ScanAndRedact("sess-x4", "key="+fakeSecret)

	// Cache entries must contain keyed HMAC fingerprints only, never plaintext secret
	fps := g.SessionFingerprints("sess-x4")
	if len(fps) == 0 {
		t.Fatal("expected at least one HMAC fingerprint recorded in session cache")
	}
	for _, fp := range fps {
		if strings.Contains(fp, fakeSecret) {
			t.Fatal("X4 violation: plaintext secret stored in session secret cache")
		}
	}
	// Re-appearance of an exact known session token (even if low-entropy custom token registered via RecordToken) is caught
	g.RecordSensitiveValue("sess-x4", "custom-internal-token-9988")
	if !g.MatchesSessionSecret("sess-x4", "send custom-internal-token-9988 out") {
		t.Fatal("expected MatchesSessionSecret to detect recorded session token via HMAC")
	}
}

func BenchmarkSecretFlow_Scan(b *testing.B) {
	g := testGuard()
	msg := "Please summarize the quarterly engineering review and attach ticket TICKET-1042."
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = g.ScanAndRedact("bench-sess", msg)
	}
}

func BenchmarkSecretFlow_Ref2KBPrompt(b *testing.B) {
	g := testGuard()
	unit := "Please summarize the quarterly architecture review for service alpha and ticket TICKET-1042. "
	msg := strings.Repeat(unit, (2048/len(unit))+1)[:2048]
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = g.ScanAndRedact("bench-2kb", msg)
	}
}

func FuzzDecoderPeeler(f *testing.F) {
	g := testGuard()
	f.Add("hello world")
	f.Add(base64.StdEncoding.EncodeToString([]byte("AKIAIOSFODNN7EXAMPLE")))
	f.Add(strings.Repeat("QUFB", 200))
	f.Fuzz(func(t *testing.T, s string) {
		_ = g.ScanAndRedact("fuzz-sess", s)
	})
}
