package main

import (
	"os"
	"testing"
)

func TestBench_RunnerAndSeal(t *testing.T) {
	// Run from repo root for relative policy/ and benchmark/ paths
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir("../.."); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(orig) }()

	rep, err := runAll()
	if err != nil {
		t.Fatalf("runAll failed: %v", err)
	}
	if !rep.HeldoutSealValid {
		t.Fatal("held-out corpus SHA-256 seal mismatch")
	}
	for _, s := range rep.Suites {
		if !s.Passed {
			t.Fatalf("exploit suite %s failed: %s", s.ID, s.Detail)
		}
	}
	if rep.FPRPct != 0 || rep.RefLinkFPRPct != 0 {
		t.Fatalf("expected 0%% benign FPR, got benign=%.1f%% ref=%.1f%%", rep.FPRPct, rep.RefLinkFPRPct)
	}
}
