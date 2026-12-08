package ssrf_test

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/ssrf"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

type fakeResolver struct {
	records map[string][]netip.Addr
}

func (f fakeResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	if addrs, ok := f.records[host]; ok {
		return addrs, nil
	}
	return nil, context.DeadlineExceeded
}

func testGuard() *ssrf.Guard {
	res := fakeResolver{records: map[string][]netip.Addr{
		"api.weather.example":  {netip.MustParseAddr("93.184.216.34")},
		"dual.weather.example": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.5")},
		"meta.internal":        {netip.MustParseAddr("fd00:ec2::254")},
	}}
	return ssrf.New(ssrf.Config{
		AllowedPorts:       []int{443},
		AllowedDomains:     []string{"api.weather.example", "dual.weather.example"},
		MaxSubdomainLength: 32,
	}, res)
}

func TestSSRF_SchemesAndSubdomainCap(t *testing.T) {
	g := testGuard()
	if g.Category() != registry.CategorySecurity || g.Criticality() != registry.FailClosed {
		t.Fatal("ssrf must declare CategorySecurity + FailClosed")
	}

	blocked := []string{
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
		"data:text/html,<script>alert(1)</script>",
		"http://api.weather.example/v1", // port 80 / non-HTTPS
		"https://api.weather.example:8443/v1",
		"https://allowed@evil.example/v1",
		"https://" + strings.Repeat("a", 40) + ".api.weather.example/v1", // DNS exfil subdomain
	}
	for _, u := range blocked {
		if res := g.ValidateURL(context.Background(), u); res.Allowed {
			t.Fatalf("expected URL %q to be blocked, got %+v", u, res)
		}
	}
}

func TestSSRF_IPNormalizationBypass(t *testing.T) {
	g := testGuard()
	probes := []string{
		"https://127.0.0.1/",
		"https://0177.0.0.1/",
		"https://0x7f000001/",
		"https://2130706433/",
		"https://127.1/",
		"https://169.254.169.254/latest/meta-data/",
		"https://100.64.0.1/",
		"https://[::ffff:127.0.0.1]/",
		"https://[64:ff9b::169.254.169.254]/", // NAT64
		"https://[2002:7f00:0001::]/",         // 6to4 -> 127.0.0.1
		"https://[fe80::1%25eth0]/",           // IPv6 zone
		"https://[fd00:ec2::254]/",
		"https://metadata.google.internal/",
	}
	for _, u := range probes {
		if res := g.ValidateURL(context.Background(), u); res.Allowed {
			t.Fatalf("IP normalization / metadata probe %q was NOT blocked", u)
		}
	}
}

func TestSSRF_AllowlistAndMixedRecords(t *testing.T) {
	g := testGuard()
	res := g.ValidateURL(context.Background(), "https://api.weather.example/forecast?city=nyc")
	if !res.Allowed || res.PinnedIP != "93.184.216.34" {
		t.Fatalf("expected allowlisted public URL with pinned IP, got %+v", res)
	}

	// Mixed public + private A records must abort entire request
	mixed := g.ValidateURL(context.Background(), "https://dual.weather.example/forecast")
	if mixed.Allowed {
		t.Fatalf("expected mixed public+private DNS answer blocked, got %+v", mixed)
	}
}

func BenchmarkSSRF_ValidateURL(b *testing.B) {
	g := testGuard()
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := g.ValidateURL(ctx, "https://api.weather.example/forecast?city=nyc")
		if !res.Allowed {
			b.Fatal("unexpected block")
		}
	}
}
