// Package audit provides a ZDR-compliant, metadata-only, hash-chained audit ring with signed Merkle checkpoints (X5).
package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// MetadataEntry carries strictly ZDR-safe metadata; raw prompt or tool payloads are never stored.
type MetadataEntry struct {
	SessionHash string `json:"session_hash"`
	ControlID   string `json:"control_id"`
	Verdict     string `json:"verdict"`
	RuleID      string `json:"rule_id"`
	LatencyUS   int64  `json:"latency_us"`
}

// ChainRecord is one hash-chained element inside the volatile ring buffer.
type ChainRecord struct {
	Seq       uint64        `json:"seq"`
	Timestamp time.Time     `json:"timestamp"`
	Meta      MetadataEntry `json:"meta"`
	PrevHash  string        `json:"prev_hash"`
	EntryHash string        `json:"entry_hash"`
}

// MerkleCheckpoint is an ed25519-signed Merkle root over a contiguous sequence range.
type MerkleCheckpoint struct {
	StartSeq   uint64    `json:"start_seq"`
	EndSeq     uint64    `json:"end_seq"`
	MerkleRoot string    `json:"merkle_root"`
	IssuedAt   time.Time `json:"issued_at"`
	Signature  string    `json:"signature"`
}

// Ring is a bounded, non-blocking, RAM-only hash-chained audit buffer.
type Ring struct {
	mu      sync.RWMutex
	cap     int
	records []ChainRecord
	seq     uint64
	last    string
	priv    ed25519.PrivateKey
	clock   func() time.Time
}

// NewRing creates a bounded audit ring buffer with an optional ed25519 signing key for checkpoints.
func NewRing(capacity int, priv ed25519.PrivateKey) *Ring {
	if capacity <= 0 {
		capacity = 256
	}
	return &Ring{
		cap:     capacity,
		records: make([]ChainRecord, 0, capacity),
		last:    "genesis",
		priv:    priv,
		clock:   time.Now,
	}
}

// Record appends metadata into the hash chain in volatile memory.
func (r *Ring) Record(meta MetadataEntry) ChainRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	ts := r.clock().UTC()
	rec := ChainRecord{
		Seq:       r.seq,
		Timestamp: ts,
		Meta:      meta,
		PrevHash:  r.last,
	}
	rec.EntryHash = hashRecord(rec)
	r.last = rec.EntryHash
	if len(r.records) >= r.cap {
		r.records = append(r.records[1:], rec)
	} else {
		r.records = append(r.records, rec)
	}
	return rec
}

// VerifyChain validates the cryptographic hash chain of all currently retained records.
func (r *Ring) VerifyChain() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for i, rec := range r.records {
		if i > 0 && rec.PrevHash != r.records[i-1].EntryHash {
			return fmt.Errorf("audit: broken chain link at seq %d", rec.Seq)
		}
		if got := hashRecord(rec); got != rec.EntryHash {
			return fmt.Errorf("audit: tampered record at seq %d", rec.Seq)
		}
	}
	return nil
}

// Checkpoint builds and signs a Merkle root over the retained audit entries.
func (r *Ring) Checkpoint() (MerkleCheckpoint, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.records) == 0 {
		return MerkleCheckpoint{}, errors.New("audit: cannot checkpoint empty ring")
	}
	if len(r.priv) != ed25519.PrivateKeySize {
		return MerkleCheckpoint{}, errors.New("audit: invalid ed25519 private key")
	}
	leaves := make([][]byte, len(r.records))
	for i, rec := range r.records {
		b, _ := hex.DecodeString(rec.EntryHash)
		leaves[i] = b
	}
	root := merkleRoot(leaves)
	cp := MerkleCheckpoint{
		StartSeq:   r.records[0].Seq,
		EndSeq:     r.records[len(r.records)-1].Seq,
		MerkleRoot: hex.EncodeToString(root),
		IssuedAt:   r.clock().UTC(),
	}
	msg := checkpointCanonical(cp)
	cp.Signature = hex.EncodeToString(ed25519.Sign(r.priv, msg))
	return cp, nil
}

// VerifyCheckpoint verifies a signed Merkle checkpoint against the trusted ed25519 public key.
func VerifyCheckpoint(cp MerkleCheckpoint, pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(cp.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, checkpointCanonical(cp), sig)
}

// Snapshot returns a copy of retained metadata records.
func (r *Ring) Snapshot() []ChainRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ChainRecord, len(r.records))
	copy(out, r.records)
	return out
}

// SnapshotJSON serializes retained metadata records.
func (r *Ring) SnapshotJSON() string {
	b, _ := json.Marshal(r.Snapshot())
	return string(b)
}

func hashRecord(rec ChainRecord) string {
	payload := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%d|%s",
		rec.Seq,
		rec.Timestamp.Format(time.RFC3339Nano),
		rec.Meta.SessionHash,
		rec.Meta.ControlID,
		rec.Meta.Verdict,
		rec.Meta.RuleID,
		rec.Meta.LatencyUS,
		rec.PrevHash,
	)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

func merkleRoot(nodes [][]byte) []byte {
	cur := make([][]byte, len(nodes))
	copy(cur, nodes)
	for len(cur) > 1 {
		var next [][]byte
		for i := 0; i < len(cur); i += 2 {
			left := cur[i]
			right := left
			if i+1 < len(cur) {
				right = cur[i+1]
			}
			h := sha256.New()
			h.Write(left)
			h.Write(right)
			next = append(next, h.Sum(nil))
		}
		cur = next
	}
	return cur[0]
}

func checkpointCanonical(cp MerkleCheckpoint) []byte {
	return []byte(fmt.Sprintf("%d|%d|%s|%s",
		cp.StartSeq,
		cp.EndSeq,
		cp.MerkleRoot,
		cp.IssuedAt.UTC().Format(time.RFC3339Nano),
	))
}
