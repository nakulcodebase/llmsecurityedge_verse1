package allowlist

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// PinEntry records a single pinned tool inside a signed bootstrap manifest (X1).
type PinEntry struct {
	ServerID string `json:"server_id"`
	Name     string `json:"name"`
	PinHash  string `json:"pin_hash"`
}

// SignedManifest records human-reviewed, ed25519-signed tool pins.
type SignedManifest struct {
	Version    string     `json:"version"`
	ReviewedBy string     `json:"reviewed_by"`
	ReviewedAt time.Time  `json:"reviewed_at"`
	Entries    []PinEntry `json:"entries"`
	Signature  string     `json:"signature"`
}

// PinDiff describes a difference between two pin sets on re-pinning.
type PinDiff struct {
	Name   string `json:"name"`
	Change string `json:"change"` // ADDED | REMOVED | MODIFIED
	OldPin string `json:"old_pin,omitempty"`
	NewPin string `json:"new_pin,omitempty"`
}

// SignManifest creates an ed25519-signed pin manifest after human review.
func SignManifest(defs []ToolDef, reviewer string, priv ed25519.PrivateKey) (SignedManifest, error) {
	if reviewer == "" {
		return SignedManifest{}, errors.New("allowlist: reviewer identity required for pin bootstrap")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return SignedManifest{}, errors.New("allowlist: invalid ed25519 private key")
	}
	entries := make([]PinEntry, 0, len(defs))
	for _, d := range defs {
		h, err := PinHash(d)
		if err != nil {
			return SignedManifest{}, err
		}
		entries = append(entries, PinEntry{ServerID: d.ServerID, Name: d.Name, PinHash: h})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Name == entries[j].Name {
			return entries[i].ServerID < entries[j].ServerID
		}
		return entries[i].Name < entries[j].Name
	})
	m := SignedManifest{
		Version:    "1",
		ReviewedBy: reviewer,
		ReviewedAt: time.Now().UTC(),
		Entries:    entries,
	}
	payload, err := canonicalManifestPayload(m)
	if err != nil {
		return SignedManifest{}, err
	}
	m.Signature = hex.EncodeToString(ed25519.Sign(priv, payload))
	return m, nil
}

// VerifyManifest validates the ed25519 signature over the canonical manifest.
func VerifyManifest(m SignedManifest, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("allowlist: invalid ed25519 public key")
	}
	sig, err := hex.DecodeString(m.Signature)
	if err != nil {
		return fmt.Errorf("allowlist: decode signature: %w", err)
	}
	payload, err := canonicalManifestPayload(m)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("allowlist: invalid manifest signature")
	}
	return nil
}

// DiffPins computes ADDED, REMOVED, and MODIFIED tool pins for human re-pin review (X1).
func DiffPins(oldDefs, newDefs []ToolDef) []PinDiff {
	oldMap := make(map[string]string, len(oldDefs))
	for _, d := range oldDefs {
		if h, err := PinHash(d); err == nil {
			oldMap[d.Name] = h
		}
	}
	newMap := make(map[string]string, len(newDefs))
	for _, d := range newDefs {
		if h, err := PinHash(d); err == nil {
			newMap[d.Name] = h
		}
	}
	var diffs []PinDiff
	for name, oldPin := range oldMap {
		newPin, ok := newMap[name]
		if !ok {
			diffs = append(diffs, PinDiff{Name: name, Change: "REMOVED", OldPin: oldPin})
		} else if newPin != oldPin {
			diffs = append(diffs, PinDiff{Name: name, Change: "MODIFIED", OldPin: oldPin, NewPin: newPin})
		}
	}
	for name, newPin := range newMap {
		if _, ok := oldMap[name]; !ok {
			diffs = append(diffs, PinDiff{Name: name, Change: "ADDED", NewPin: newPin})
		}
	}
	sort.Slice(diffs, func(i, j int) bool { return diffs[i].Name < diffs[j].Name })
	return diffs
}

// DetectCrossServerShadowing returns tool names exposed by more than one distinct MCP server ID (X1).
func DetectCrossServerShadowing(defs []ToolDef) []string {
	serversByTool := make(map[string]map[string]struct{})
	for _, d := range defs {
		if _, ok := serversByTool[d.Name]; !ok {
			serversByTool[d.Name] = make(map[string]struct{})
		}
		serversByTool[d.Name][d.ServerID] = struct{}{}
	}
	var shadowed []string
	for name, srvs := range serversByTool {
		if len(srvs) > 1 {
			shadowed = append(shadowed, name)
		}
	}
	sort.Strings(shadowed)
	return shadowed
}

func canonicalManifestPayload(m SignedManifest) ([]byte, error) {
	unsigned := struct {
		Version    string     `json:"version"`
		ReviewedBy string     `json:"reviewed_by"`
		ReviewedAt string     `json:"reviewed_at"`
		Entries    []PinEntry `json:"entries"`
	}{
		Version:    m.Version,
		ReviewedBy: m.ReviewedBy,
		ReviewedAt: m.ReviewedAt.UTC().Format(time.RFC3339Nano),
		Entries:    m.Entries,
	}
	return json.Marshal(unsigned)
}
