// Package ssrf implements Control 4 & H2 IP/URL normalization, domain/port allowlists, and DNS validation.
package ssrf

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// Resolver is an injectable DNS seam so unit and adversarial tests never touch the real network.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Config configures Control 4 / H2 validation.
type Config struct {
	AllowedPorts       []int
	AllowedDomains     []string
	MaxSubdomainLength int
	AllowHTTP          bool
}

// Result captures the deterministic URL/SSRF decision and pinned IP.
type Result struct {
	Allowed     bool         `json:"allowed"`
	RuleID      string       `json:"rule_id"`
	Reason      string       `json:"reason,omitempty"`
	PinnedIP    string       `json:"pinned_ip,omitempty"`
	PinnedAddrs []netip.Addr `json:"-"`
	Host        string       `json:"host,omitempty"`
	Port        int          `json:"port,omitempty"`
}

// Guard validates external URLs and resolved IPs before any outbound connection.
type Guard struct {
	allowedPorts   map[int]struct{}
	allowedDomains map[string]struct{}
	maxSubLen      int
	allowHTTP      bool
	resolver       Resolver
}

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix    = netip.MustParsePrefix("198.18.0.0/15")
	ietfPrefix     = netip.MustParsePrefix("192.0.0.0/24")
	testNet1       = netip.MustParsePrefix("192.0.2.0/24")
	testNet2       = netip.MustParsePrefix("198.51.100.0/24")
	testNet3       = netip.MustParsePrefix("203.0.113.0/24")
	reservedV4     = netip.MustParsePrefix("240.0.0.0/4")
	nat64Prefix    = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local     = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour      = netip.MustParsePrefix("2002::/16")
	teredoPrefix   = netip.MustParsePrefix("2001::/32")
	docV6          = netip.MustParsePrefix("2001:db8::/32")
	discardV6      = netip.MustParsePrefix("100::/64")
	ec2MetaV6      = netip.MustParseAddr("fd00:ec2::254")
	blockedHostSet = map[string]struct{}{
		"localhost":                {},
		"metadata.google.internal": {},
		"metadata.aws.internal":    {},
		"instance-data":            {},
	}
)

// New constructs an SSRF guard with an injectable Resolver.
func New(cfg Config, resolver Resolver) *Guard {
	ports := make(map[int]struct{}, len(cfg.AllowedPorts))
	for _, p := range cfg.AllowedPorts {
		ports[p] = struct{}{}
	}
	if len(ports) == 0 {
		ports[443] = struct{}{}
	}
	domains := make(map[string]struct{}, len(cfg.AllowedDomains))
	for _, d := range cfg.AllowedDomains {
		domains[strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")] = struct{}{}
	}
	maxSub := cfg.MaxSubdomainLength
	if maxSub <= 0 {
		maxSub = 63
	}
	return &Guard{
		allowedPorts:   ports,
		allowedDomains: domains,
		maxSubLen:      maxSub,
		allowHTTP:      cfg.AllowHTTP,
		resolver:       resolver,
	}
}

func (g *Guard) ID() string                      { return "ssrf" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// ValidateURL parses rawURL, enforces scheme/userinfo/port/subdomain/domain rules,
// resolves DNS once, and rejects the entire request if ANY returned address is non-public.
func (g *Guard) ValidateURL(ctx context.Context, rawURL string) Result {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return Result{Allowed: false, RuleID: "C4-INVALID-URL", Reason: err.Error()}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(g.allowHTTP && scheme == "http") {
		return Result{Allowed: false, RuleID: "C4-BLOCKED-SCHEME", Reason: "scheme not allowed: " + scheme}
	}
	if u.User != nil {
		return Result{Allowed: false, RuleID: "H2-USERINFO-REJECTED", Reason: "userinfo in URL is forbidden"}
	}
	rawHost := u.Hostname()
	if rawHost == "" {
		return Result{Allowed: false, RuleID: "C4-EMPTY-HOST", Reason: "missing hostname"}
	}
	// Reject IPv6 zone identifiers immediately
	if strings.Contains(rawHost, "%") {
		return Result{Allowed: false, RuleID: "H2-IPV6-ZONE", Reason: "IPv6 zone IDs are forbidden"}
	}
	port := 443
	if scheme == "http" {
		port = 80
	}
	if ps := u.Port(); ps != "" {
		p, err := strconv.Atoi(ps)
		if err != nil || p <= 0 || p > 65535 {
			return Result{Allowed: false, RuleID: "C4-INVALID-PORT", Reason: "invalid port"}
		}
		port = p
	}
	if _, ok := g.allowedPorts[port]; !ok {
		return Result{Allowed: false, RuleID: "H2-PORT-BLOCKED", Reason: "port not in allowlist"}
	}

	host := strings.TrimSuffix(strings.ToLower(rawHost), ".")
	if _, blocked := blockedHostSet[host]; blocked || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") {
		return Result{Allowed: false, RuleID: "H2-METADATA-OR-LOCAL-HOST", Reason: "blocked internal hostname"}
	}
	if isNonCanonicalIPLiteral(host) {
		return Result{Allowed: false, RuleID: "H2-NONCANONICAL-IP", Reason: "octal/hex/decimal/shortened IP literal rejected"}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !IsPublicIP(addr) {
			return Result{Allowed: false, RuleID: "H2-NONPUBLIC-IP", Reason: "IP literal is non-public"}
		}
		// Literal IPs also fail domain allowlist if an allowlist is configured
		if len(g.allowedDomains) > 0 {
			if _, ok := g.allowedDomains[host]; !ok {
				return Result{Allowed: false, RuleID: "C4-DOMAIN-NOT-ALLOWED", Reason: "IP literal not in domain allowlist"}
			}
		}
		return Result{Allowed: true, RuleID: "C4-ALLOW", PinnedIP: addr.String(), PinnedAddrs: []netip.Addr{addr}, Host: host, Port: port}
	}

	// Subdomain label length cap against DNS exfiltration
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if len(lbl) > g.maxSubLen {
			return Result{Allowed: false, RuleID: "C4-SUBDOMAIN-EXFIL-CAP", Reason: "subdomain label exceeds length cap"}
		}
	}

	if len(g.allowedDomains) > 0 && !g.isDomainAllowed(host) {
		return Result{Allowed: false, RuleID: "C4-DOMAIN-NOT-ALLOWED", Reason: "domain not in allowlist"}
	}
	if g.resolver == nil {
		return Result{Allowed: false, RuleID: "H2-NO-RESOLVER", Reason: "resolver unavailable (fail-closed)"}
	}

	addrs, err := g.resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return Result{Allowed: false, RuleID: "H2-DNS-FAIL", Reason: "DNS lookup failed or empty"}
	}
	for _, a := range addrs {
		if !IsPublicIP(a) {
			return Result{Allowed: false, RuleID: "H2-DNS-NONPUBLIC", Reason: "resolved record includes non-public IP"}
		}
	}
	return Result{
		Allowed:     true,
		RuleID:      "C4-ALLOW",
		PinnedIP:    addrs[0].String(),
		PinnedAddrs: addrs,
		Host:        host,
		Port:        port,
	}
}

func (g *Guard) isDomainAllowed(host string) bool {
	if _, ok := g.allowedDomains[host]; ok {
		return true
	}
	for dom := range g.allowedDomains {
		if strings.HasSuffix(host, "."+dom) {
			return true
		}
	}
	return false
}

// IsPublicIP evaluates an IP address after stripping zones and unwrapping mapped/NAT64/6to4/Teredo IPv4 embeddings.
func IsPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if addr == ec2MetaV6 {
		return false
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr.Is4() {
		if cgnatPrefix.Contains(addr) || benchPrefix.Contains(addr) || ietfPrefix.Contains(addr) ||
			testNet1.Contains(addr) || testNet2.Contains(addr) || testNet3.Contains(addr) || reservedV4.Contains(addr) {
			return false
		}
		return true
	}
	// IPv6 transition/embedded IPv4 checks
	if docV6.Contains(addr) || discardV6.Contains(addr) {
		return false
	}
	if nat64Prefix.Contains(addr) || nat64Local.Contains(addr) {
		b := addr.As16()
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return IsPublicIP(embedded)
	}
	if sixToFour.Contains(addr) {
		b := addr.As16()
		embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		return IsPublicIP(embedded)
	}
	if teredoPrefix.Contains(addr) {
		b := addr.As16()
		// Teredo stores obfuscated client IPv4 in the last 4 bytes XOR 0xFF
		embedded := netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff})
		if !IsPublicIP(embedded) {
			return false
		}
		return false // Block Teredo tunneling altogether on zero-TOCTOU egress
	}
	return true
}

// isNonCanonicalIPLiteral rejects decimal integer IPs, hex IPs, octal octets, and shortened IPv4 forms.
func isNonCanonicalIPLiteral(host string) bool {
	if host == "" || strings.Contains(host, ":") {
		return false
	}
	// Single numeric token (e.g. 2130706433 or 0x7f000001)
	if isNumericOrHexToken(host) {
		return true
	}
	parts := strings.Split(host, ".")
	// Shortened numeric IPv4 like 127.1 or 127.0.1
	if len(parts) >= 2 && len(parts) < 4 {
		allNum := true
		for _, p := range parts {
			if !isNumericOrHexToken(p) {
				allNum = false
				break
			}
		}
		if allNum {
			return true
		}
	}
	// Dotted 4-part with octal leading zeros or hex 0x
	if len(parts) == 4 {
		for _, p := range parts {
			if strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X") {
				return true
			}
			if len(p) > 1 && strings.HasPrefix(p, "0") && isAllDigits(p) {
				return true
			}
		}
	}
	return net.ParseIP(host) != nil && func() bool {
		_, err := netip.ParseAddr(host)
		return err != nil
	}()
}

func isNumericOrHexToken(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if len(s) == 2 {
			return false
		}
		for i := 2; i < len(s); i++ {
			c := s[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	return isAllDigits(s)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
