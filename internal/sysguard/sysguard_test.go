package sysguard_test

import (
	"fmt"
	"strings"
	"syscall"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/sysguard"
)

func TestSysguard_DisableCoreDumpsAndRedactedKeys(t *testing.T) {
	if err := sysguard.DisableCoreDumps(); err != nil {
		t.Fatalf("DisableCoreDumps failed: %v", err)
	}
	var rlim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &rlim); err != nil {
		t.Fatalf("Getrlimit failed: %v", err)
	}
	if rlim.Cur != 0 || rlim.Max != 0 {
		t.Fatalf("expected RLIMIT_CORE cur=0 max=0, got cur=%d max=%d", rlim.Cur, rlim.Max)
	}

	secret := sysguard.SecretBytes([]byte("super-secret-32-byte-hmac-key-0001"))
	if strings.Contains(fmt.Sprint(secret), "super-secret") {
		t.Fatal("SecretBytes String() leaked secret material")
	}
	if strings.Contains(fmt.Sprintf("%#v", secret), "super-secret") {
		t.Fatal("SecretBytes GoString() leaked secret material")
	}
}

func TestSysguard_LoadKeysFromEnvRejectsShortOrMissing(t *testing.T) {
	t.Setenv("FIREWALL_HITL_HMAC_KEY", "short")
	t.Setenv("FIREWALL_SESSION_MAC_KEY", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if _, err := sysguard.LoadRuntimeKeys(); err == nil {
		t.Fatal("expected error for short HITL HMAC key")
	}
}
