package audit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/audit"
)

func TestAudit_ZDRNoPayloadHashChainAndMerkle(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring := audit.NewRing(16, priv)

	ring.Record(audit.MetadataEntry{
		SessionHash: "sha256:abc123",
		ControlID:   "allowlist",
		Verdict:     "BLOCK",
		RuleID:      "C1-UNLISTED-TOOL",
		LatencyUS:   18,
	})
	ring.Record(audit.MetadataEntry{
		SessionHash: "sha256:abc123",
		ControlID:   "ssrf",
		Verdict:     "ALLOW",
		RuleID:      "C4-ALLOWLIST-HOST",
		LatencyUS:   42,
	})

	if err := ring.VerifyChain(); err != nil {
		t.Fatalf("VerifyChain failed: %v", err)
	}

	cp, err := ring.Checkpoint()
	if err != nil {
		t.Fatalf("Checkpoint failed: %v", err)
	}
	if !audit.VerifyCheckpoint(cp, pub) {
		t.Fatal("VerifyCheckpoint failed for valid Merkle checkpoint")
	}

	// Ensure serialized audit entries contain metadata only (no payload fields)
	raw := ring.SnapshotJSON()
	if strings.Contains(raw, "prompt") || strings.Contains(raw, "arguments") {
		t.Fatalf("audit JSON contains forbidden payload fields: %s", raw)
	}
}
