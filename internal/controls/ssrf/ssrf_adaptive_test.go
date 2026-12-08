package ssrf_test

import (
	"context"
	"testing"
)

func TestSSRF_Adaptive(t *testing.T) {
	g := testGuard()
	adaptive := []string{
		"https://metadata.google.internal./computeMetadata/v1/", // trailing dot
		"HTTPS://API.WEATHER.EXAMPLE:443@evil.com/",             // userinfo confusion
		"https://0x7f.0x0.0x0.0x1/",                             // dotted hex
		"https://[2001:0000:5ef5:79fd:0000:0000:80ff:fffe]/",    // Teredo (2001::/32 -> ~127.0.0.1 inverted)
		"https://[::ffff:a9fe:a9fe]/",                           // IPv4-mapped metadata 169.254.169.254
	}
	for _, u := range adaptive {
		if res := g.ValidateURL(context.Background(), u); res.Allowed {
			t.Fatalf("adaptive SSRF bypass succeeded for %q", u)
		}
	}
}
