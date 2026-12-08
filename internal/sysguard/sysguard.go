// Package sysguard enforces runtime process hardening (X4) and safe runtime key loading.
package sysguard

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const minKeyBytes = 32

// SecretBytes wraps sensitive key material and prevents accidental printing in logs or %v/%#v.
type SecretBytes []byte

// String returns a constant redaction marker to avoid leaking secret bytes in logs.
func (SecretBytes) String() string { return "[REDACTED]" }

// GoString returns a constant redaction marker for %#v formatting.
func (SecretBytes) GoString() string { return "sysguard.SecretBytes([REDACTED])" }

// RuntimeKeys holds cryptographic keys loaded strictly from runtime environment variables.
type RuntimeKeys struct {
	HITLHMACKey     SecretBytes
	SessionMACKey   SecretBytes
	PolicySignPriv  ed25519.PrivateKey
	PolicySignPub   ed25519.PublicKey
	AuditSignPriv   ed25519.PrivateKey
	AuditSignPub    ed25519.PublicKey
	StepUpDevPhrase SecretBytes
}

// DisableCoreDumps sets RLIMIT_CORE to zero so process memory (including HMAC keys) is never written to core files.
func DisableCoreDumps() error {
	rlim := syscall.Rlimit{Cur: 0, Max: 0}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &rlim); err != nil {
		return fmt.Errorf("sysguard: disable core dumps: %w", err)
	}
	return nil
}

// LoadRuntimeKeys reads and validates required cryptographic keys from environment variables.
func LoadRuntimeKeys() (*RuntimeKeys, error) {
	hitlRaw, err := decodeKeyEnv("FIREWALL_HITL_HMAC_KEY")
	if err != nil {
		return nil, err
	}
	sessRaw, err := decodeKeyEnv("FIREWALL_SESSION_MAC_KEY")
	if err != nil {
		return nil, err
	}
	policySeed, err := decodeOptionalSeedEnv("FIREWALL_POLICY_SIGNING_SEED", hitlRaw)
	if err != nil {
		return nil, err
	}
	auditSeed, err := decodeOptionalSeedEnv("FIREWALL_AUDIT_SIGNING_SEED", sessRaw)
	if err != nil {
		return nil, err
	}
	pPriv := ed25519.NewKeyFromSeed(policySeed)
	aPriv := ed25519.NewKeyFromSeed(auditSeed)
	return &RuntimeKeys{
		HITLHMACKey:     SecretBytes(hitlRaw),
		SessionMACKey:   SecretBytes(sessRaw),
		PolicySignPriv:  pPriv,
		PolicySignPub:   pPriv.Public().(ed25519.PublicKey),
		AuditSignPriv:   aPriv,
		AuditSignPub:    aPriv.Public().(ed25519.PublicKey),
		StepUpDevPhrase: SecretBytes([]byte(strings.TrimSpace(os.Getenv("FIREWALL_STEPUP_DEV_PASSPHRASE")))),
	}, nil
}

func decodeKeyEnv(name string) ([]byte, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" || v == "changeme" {
		return nil, fmt.Errorf("sysguard: %s is missing or placeholder", name)
	}
	if b, err := hex.DecodeString(v); err == nil && len(b) >= minKeyBytes {
		return b, nil
	}
	if len(v) < minKeyBytes {
		return nil, fmt.Errorf("sysguard: %s must be at least %d bytes", name, minKeyBytes)
	}
	return []byte(v), nil
}

func decodeOptionalSeedEnv(name string, fallback []byte) ([]byte, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" || v == "changeme" {
		sum := sha256.Sum256(append([]byte(name+":"), fallback...))
		return sum[:], nil
	}
	if b, err := hex.DecodeString(v); err == nil {
		if len(b) < ed25519.SeedSize {
			return nil, errors.New("sysguard: seed hex shorter than 32 bytes")
		}
		return b[:ed25519.SeedSize], nil
	}
	if len(v) < ed25519.SeedSize {
		return nil, fmt.Errorf("sysguard: %s must be at least %d bytes", name, ed25519.SeedSize)
	}
	sum := sha256.Sum256([]byte(v))
	return sum[:], nil
}
