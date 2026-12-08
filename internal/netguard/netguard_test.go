package netguard_test

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/ssrf"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/netguard"
)

type rebindingResolver struct {
	calls atomic.Int32
}

func (r *rebindingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	n := r.calls.Add(1)
	if host == "rebind.example.com" {
		if n == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		// 2nd DNS answer would return loopback/metadata if re-queried!
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if host == "api.example.com" {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	if host == "internal.evil.example" {
		return []netip.Addr{netip.MustParseAddr("10.0.0.8")}, nil
	}
	return nil, errors.New("unknown host")
}

func TestH2_DNSRebinding(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "rebind.example.com" {
			t.Fatalf("expected original Host header preserved, got %q", r.Host)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	res := &rebindingResolver{}
	g := ssrf.New(ssrf.Config{
		AllowedPorts:   []int{443},
		AllowedDomains: []string{"rebind.example.com"},
	}, res)

	var dialedAddr string
	client := netguard.NewClient(netguard.ZoneMCPOutbound, g, netguard.Options{
		TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
		// Test hook maps validated public IP:443 to the local httptest TLS listener AFTER Control() validates public IP+port
		TestDialOverride: func(ctx context.Context, network, validatedAddr string) (net.Conn, error) {
			dialedAddr = validatedAddr
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})

	req, _ := http.NewRequest(http.MethodGet, "https://rebind.example.com/data", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected resolve-once pinned request to succeed, got %v", err)
	}
	_ = resp.Body.Close()

	if resp.Header.Get("X-Firewall-Pinned-IP") != "93.184.216.34" {
		t.Fatalf("expected pinned IP header 93.184.216.34, got %q", resp.Header.Get("X-Firewall-Pinned-IP"))
	}
	if res.calls.Load() != 1 {
		t.Fatalf("TOCTOU violation: expected exactly 1 DNS lookup, got %d", res.calls.Load())
	}
	if dialedAddr != "93.184.216.34:443" {
		t.Fatalf("expected dial target to be pinned IP 93.184.216.34:443, got %q", dialedAddr)
	}
}

func TestH2_SocketControlRejectsInternal(t *testing.T) {
	ctrl := netguard.SocketControl([]int{443}, ssrf.IsPublicIP)
	if err := ctrl("tcp4", "127.0.0.1:443", nil); err == nil {
		t.Fatal("expected socket Control to reject loopback 127.0.0.1")
	}
	if err := ctrl("tcp4", "169.254.169.254:443", nil); err == nil {
		t.Fatal("expected socket Control to reject metadata 169.254.169.254")
	}
	if err := ctrl("tcp4", "93.184.216.34:8080", nil); err == nil {
		t.Fatal("expected socket Control to reject disallowed port 8080")
	}
	if err := ctrl("tcp4", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("expected socket Control to allow public IP on port 443, got %v", err)
	}
}

func TestH2_RedirectAndPortBypass(t *testing.T) {
	// Mock server redirects to internal metadata endpoint
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/auth-redir" {
			http.Redirect(w, r, "https://api.example.com/next", http.StatusFound)
			return
		}
		http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	g := ssrf.New(ssrf.Config{
		AllowedPorts:   []int{443},
		AllowedDomains: []string{"api.example.com"},
	}, &rebindingResolver{})

	client := netguard.NewClient(netguard.ZoneMCPOutbound, g, netguard.Options{
		TLSClientConfig:     srv.Client().Transport.(*http.Transport).TLSClientConfig,
		DenyRedirectsOnAuth: true,
		MaxRedirects:        3,
		TestDialOverride: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})

	// Redirect to internal metadata IP must fail
	req1, _ := http.NewRequest(http.MethodGet, "https://api.example.com/start", nil)
	if _, err := client.Do(req1); err == nil {
		t.Fatal("expected redirect to metadata IP to be blocked")
	}

	// Credentialed request must deny even allowlisted redirects
	req2, _ := http.NewRequest(http.MethodGet, "https://api.example.com/auth-redir", nil)
	req2.Header.Set("Authorization", "Bearer secret-token")
	if _, err := client.Do(req2); err == nil {
		t.Fatal("expected redirect on credentialed flow to be denied")
	}
}

func TestE2_ProxyEnvIgnored(t *testing.T) {
	// Set hostile proxy env var; netguard transport MUST ignore it
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:59999")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:59999")

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "direct-ok")
	}))
	defer srv.Close()

	g := ssrf.New(ssrf.Config{
		AllowedPorts:   []int{443},
		AllowedDomains: []string{"api.example.com"},
	}, &rebindingResolver{})

	client := netguard.NewClient(netguard.ZoneLLMUpstream, g, netguard.Options{
		TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
		TestDialOverride: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})

	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/v1", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("expected request to ignore HTTPS_PROXY and succeed, got %v", err)
	}
	_ = resp.Body.Close()
}

func TestE2_ZonePoolIsolation(t *testing.T) {
	var connsZoneA, connsZoneB atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()

	g := ssrf.New(ssrf.Config{
		AllowedPorts:   []int{443},
		AllowedDomains: []string{"api.example.com"},
	}, &rebindingResolver{})

	cA := netguard.NewClient(netguard.ZoneLLMUpstream, g, netguard.Options{
		TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
		TestDialOverride: func(ctx context.Context, network, _ string) (net.Conn, error) {
			connsZoneA.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})
	cB := netguard.NewClient(netguard.ZoneMCPOutbound, g, netguard.Options{
		TLSClientConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
		TestDialOverride: func(ctx context.Context, network, _ string) (net.Conn, error) {
			connsZoneB.Add(1)
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	})

	reqA, _ := http.NewRequest(http.MethodGet, "https://api.example.com/a", nil)
	rA, err := cA.Do(reqA)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(rA.Body)
	_ = rA.Body.Close()

	// Zone B must dial its own isolated transport pool (never reuse Zone A's idle connection)
	reqB, _ := http.NewRequest(http.MethodGet, "https://api.example.com/b", nil)
	rB, err := cB.Do(reqB)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(rB.Body)
	_ = rB.Body.Close()

	if connsZoneA.Load() != 1 || connsZoneB.Load() != 1 {
		t.Fatalf("expected isolated TCP connections per zone (1, 1), got (%d, %d)", connsZoneA.Load(), connsZoneB.Load())
	}
}
