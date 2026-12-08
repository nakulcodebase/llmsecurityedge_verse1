// Package netguard implements H2 (zero-TOCTOU resolve-once + socket Control) and
// E2 (dedicated per-zone http.Transport with proxy env ignored and isolated connection pools).
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/ssrf"
)

// Zone identifies a network security boundary with an isolated http.Transport pool (E2).
type Zone string

const (
	ZoneLLMUpstream Zone = "LLM_UPSTREAM"
	ZoneMCPOutbound Zone = "MCP_OUTBOUND"
	ZoneWebhookSink Zone = "WEBHOOK_SINK"
)

// Options configures a zone-isolated GuardedClient.
type Options struct {
	AllowedPorts        []int
	DenyRedirectsOnAuth bool
	MaxRedirects        int
	Timeout             time.Duration
	TLSClientConfig     *tls.Config
	// TestDialOverride is strictly a test seam for dialing local httptest servers without touching real networks.
	TestDialOverride func(ctx context.Context, network, validatedAddr string) (net.Conn, error)
}

type pinnedSlot struct {
	mu     sync.Mutex
	target string
	ip     string
}

type ctxKey struct{}

// GuardedClient wraps an isolated per-zone http.Client with zero-TOCTOU SSRF enforcement.
type GuardedClient struct {
	zone   Zone
	ssrf   *ssrf.Guard
	client *http.Client
}

// NewClient builds a dedicated http.Client with its own unshared http.Transport for zone (E2).
func NewClient(zone Zone, ssrfGuard *ssrf.Guard, opts Options) *GuardedClient {
	ports := opts.AllowedPorts
	if len(ports) == 0 {
		ports = []int{443}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	maxRedir := opts.MaxRedirects
	if maxRedir <= 0 {
		maxRedir = 3
	}

	ctrl := SocketControl(ports, ssrf.IsPublicIP)
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   ctrl,
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.TLSClientConfig != nil {
		tlsCfg = opts.TLSClientConfig.Clone()
		if tlsCfg.MinVersion < tls.VersionTLS12 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	// Dedicated transport per zone; Proxy is explicitly nil so HTTP_PROXY/HTTPS_PROXY/NO_PROXY are ignored (E2).
	tr := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       tlsCfg,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			slot, ok := ctx.Value(ctxKey{}).(*pinnedSlot)
			if !ok {
				return nil, errors.New("netguard: missing pinned IP slot (fail-closed)")
			}
			slot.mu.Lock()
			target := slot.target
			slot.mu.Unlock()
			if target == "" {
				return nil, errors.New("netguard: empty pinned dial target (fail-closed)")
			}
			// Socket-level check before TCP connect
			if err := ctrl(network, target, nil); err != nil {
				return nil, err
			}
			if opts.TestDialOverride != nil {
				return opts.TestDialOverride(ctx, network, target)
			}
			return dialer.DialContext(ctx, network, target)
		},
	}

	gc := &GuardedClient{
		zone: zone,
		ssrf: ssrfGuard,
	}
	gc.client = &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if opts.DenyRedirectsOnAuth && len(via) > 0 && hasCredentials(via[0]) {
				return errors.New("netguard: H2-AUTH-REDIRECT-DENIED")
			}
			if len(via) > maxRedir {
				return errors.New("netguard: H2-REDIRECT-CAP-EXCEEDED")
			}
			res := ssrfGuard.ValidateURL(req.Context(), req.URL.String())
			if !res.Allowed {
				return fmt.Errorf("netguard: redirect blocked (%s): %s", res.RuleID, res.Reason)
			}
			if slot, ok := req.Context().Value(ctxKey{}).(*pinnedSlot); ok {
				slot.mu.Lock()
				slot.target = net.JoinHostPort(res.PinnedIP, strconv.Itoa(res.Port))
				slot.ip = res.PinnedIP
				slot.mu.Unlock()
			}
			return nil
		},
	}
	return gc
}

// Zone returns the client's assigned E2 security zone.
func (c *GuardedClient) Zone() Zone { return c.zone }

// Do validates the request URL once, pins the resolved IP, and executes over the isolated transport.
func (c *GuardedClient) Do(req *http.Request) (*http.Response, error) {
	if c.ssrf == nil {
		return nil, errors.New("netguard: missing ssrf guard (fail-closed)")
	}
	res := c.ssrf.ValidateURL(req.Context(), req.URL.String())
	if !res.Allowed {
		return nil, fmt.Errorf("netguard: blocked (%s): %s", res.RuleID, res.Reason)
	}
	slot := &pinnedSlot{
		target: net.JoinHostPort(res.PinnedIP, strconv.Itoa(res.Port)),
		ip:     res.PinnedIP,
	}
	r2 := req.Clone(context.WithValue(req.Context(), ctxKey{}, slot))
	r2.Host = res.Host
	resp, err := c.client.Do(r2)
	if err != nil {
		return nil, err
	}
	slot.mu.Lock()
	finalIP := slot.ip
	slot.mu.Unlock()
	resp.Header.Set("X-Firewall-Pinned-IP", finalIP)
	return resp, nil
}

// SocketControl returns a net.Dialer.Control hook verifying destination IP and port before connect() (H2).
func SocketControl(allowedPorts []int, ipCheck func(netip.Addr) bool) func(network, address string, c syscall.RawConn) error {
	portSet := make(map[int]struct{}, len(allowedPorts))
	for _, p := range allowedPorts {
		portSet[p] = struct{}{}
	}
	if len(portSet) == 0 {
		portSet[443] = struct{}{}
	}
	return func(_ string, address string, _ syscall.RawConn) error {
		host, portStr, err := net.SplitHostPort(address)
		if err != nil {
			return fmt.Errorf("netguard: invalid socket address %q: %w", address, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return fmt.Errorf("netguard: invalid socket port %q", portStr)
		}
		if _, ok := portSet[port]; !ok {
			return fmt.Errorf("netguard: H2-SOCKET-PORT-BLOCKED port %d", port)
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return fmt.Errorf("netguard: H2-SOCKET-NONLITERAL-IP %q", host)
		}
		if !ipCheck(addr) {
			return fmt.Errorf("netguard: H2-SOCKET-NONPUBLIC-IP %s", addr.String())
		}
		return nil
	}
}

func hasCredentials(req *http.Request) bool {
	for _, h := range []string{"Authorization", "Cookie", "X-API-Key"} {
		if strings.TrimSpace(req.Header.Get(h)) != "" {
			return true
		}
	}
	return false
}
