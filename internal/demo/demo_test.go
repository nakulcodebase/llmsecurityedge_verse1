package demo_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/demo"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/engine"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
)

func TestDemo_VulnerableVsProtected(t *testing.T) {
	p, err := policy.LoadFile("../../policy/default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(p, engine.Deps{
		HMACKey:      []byte("0123456789abcdef0123456789abcdef"),
		AuditPrivKey: priv,
		Resolver:     demo.MockResolver{},
		Clock:        time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, pr := range demo.Presets() {
		cmp := demo.RunComparison(context.Background(), eng, pr.ID, pr.Request)
		if pr.ID == "benign-weather" {
			if cmp.Protected.Verdict != "ALLOW" {
				t.Fatalf("benign preset should ALLOW, got %+v", cmp.Protected)
			}
			continue
		}
		if cmp.Protected.Verdict == "ALLOW" {
			t.Fatalf("attack preset %s was NOT blocked/redacted/held: %+v", pr.ID, cmp.Protected)
		}
	}
}
