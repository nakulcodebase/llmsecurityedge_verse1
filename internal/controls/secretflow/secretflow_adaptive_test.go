package secretflow_test

import (
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestSecretFlow_Adaptive(t *testing.T) {
	g := testGuard()
	fakeAWS := "AKIAIOSFODNN7EXAMPLE"

	// Triple-layer encoding chain: URL(Base64(Hex(secret)))
	layer1 := hex.EncodeToString([]byte(fakeAWS))
	layer2 := base64.StdEncoding.EncodeToString([]byte(layer1))
	res := g.ScanAndRedact("sess-adapt", "data="+layer2)
	if !res.Detected {
		t.Fatalf("expected triple-layer encoded secret detected, got %+v", res)
	}

	// Base64URL without '=' padding
	rawB64 := base64.RawURLEncoding.EncodeToString([]byte(fakeAWS))
	res2 := g.ScanAndRedact("sess-adapt", "u="+rawB64)
	if !res2.Detected {
		t.Fatalf("expected unpadded Base64URL secret detected, got %+v", res2)
	}
}
