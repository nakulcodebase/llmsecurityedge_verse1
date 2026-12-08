package hitl_test

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/hitl"
)

func TestH5_ReplayTamperExpiredRace(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	mgr, err := hitl.NewManager([]byte("0123456789abcdef0123456789abcdef"), 180*time.Second, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}

	args := `{"to":"alice@docs.internal.example","body":"Quarterly update"}`
	issued, err := mgr.Issue("sess-1", "send_email", args, "v1")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Tampered 1 byte in arguments MUST fail
	tampered := strings.Replace(args, "alice", "alica", 1)
	if err := mgr.VerifyAndConsumeWithVersion("sess-1", "send_email", tampered, "v1", issued.Token); err == nil {
		t.Fatal("expected 1-byte tampered argument to be rejected")
	}

	// 2. Concurrent double-consume race: ONLY 1 winner allowed
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := mgr.VerifyAndConsumeWithVersion("sess-1", "send_email", args, "v1", issued.Token); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected atomic single-use exactly 1 win, got %d", wins.Load())
	}

	// 3. Replay after consumption MUST fail
	if err := mgr.VerifyAndConsumeWithVersion("sess-1", "send_email", args, "v1", issued.Token); err == nil {
		t.Fatal("expected replayed token to be rejected")
	}

	// 4. Expired token MUST fail
	issued2, err := mgr.Issue("sess-1", "send_email", args, "v1")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(181 * time.Second)
	if err := mgr.VerifyAndConsumeWithVersion("sess-1", "send_email", args, "v1", issued2.Token); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
}
