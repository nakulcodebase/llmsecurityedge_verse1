// Package exfil implements H3: Output Exfiltration Channel Control using a CommonMark-compliant
// AST parser (goldmark), HTML tokenizer, URL policy validator, and bounded SSE stream filter.
package exfil

import (
	"bytes"
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
	"golang.org/x/net/html"
)

// Config configures allowed output hosts/prefixes and streaming hold bounds (DEC-03).
type Config struct {
	AllowedImageHosts   []string
	AllowedLinkPrefixes []string
	MaxHoldChars        int
	RefLookaheadChars   int
}

// Result reports full-document sanitization outcome.
type Result struct {
	Stripped bool     `json:"stripped"`
	RuleID   string   `json:"rule_id"`
	Blocked  []string `json:"blocked,omitempty"`
	Output   string   `json:"output"`
}

// Guard enforces H3 CommonMark/HTML/CSS output exfiltration controls.
type Guard struct {
	allowedImgHosts   map[string]struct{}
	allowedLinkPrefix []string
	maxHoldChars      int
	refLookahead      int
	mdParser          goldmark.Markdown
}

var (
	reRefDefLine = regexp.MustCompile(`(?im)^\s*\[([^\]]+)\]:\s*<?([^>\s]+)>?(?:[ \t]+(?:"[^"]*"|'[^']*'|\([^)]*\)))?\s*$`)
	reInlineMD   = regexp.MustCompile(`(!?)\[([^\]]*)\]\(([^)]+)\)`)
	reAutoLink   = regexp.MustCompile(`<(https?://[^>\s]+|//[^>\s]+|data:[^>\s]+|javascript:[^>\s]+)>`)
	reCSSURL     = regexp.MustCompile(`(?i)url\(\s*['"]?([^'")\s]+)['"]?\s*\)`)
	reBareURL    = regexp.MustCompile(`(?i)\bhttps?://[^\s<>"')\]]+`)
	reRefUse     = regexp.MustCompile(`(!?)\[([^\]]+)\]\[([^\]]*)\]`)
)

// New constructs an H3 Guard.
func New(cfg Config) *Guard {
	imgHosts := make(map[string]struct{}, len(cfg.AllowedImageHosts))
	for _, h := range cfg.AllowedImageHosts {
		imgHosts[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	prefixes := make([]string, 0, len(cfg.AllowedLinkPrefixes))
	for _, p := range cfg.AllowedLinkPrefixes {
		if strings.TrimSpace(p) != "" {
			prefixes = append(prefixes, strings.TrimSpace(p))
		}
	}
	maxHold := cfg.MaxHoldChars
	if maxHold <= 0 {
		maxHold = 512
	}
	refLook := cfg.RefLookaheadChars
	if refLook <= 0 {
		refLook = 256
	}
	return &Guard{
		allowedImgHosts:   imgHosts,
		allowedLinkPrefix: prefixes,
		maxHoldChars:      maxHold,
		refLookahead:      refLook,
		mdParser:          goldmark.New(),
	}
}

func (g *Guard) ID() string                      { return "exfil" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// SanitizeMarkdown validates CommonMark AST nodes, reference definitions, raw HTML/CSS, and bare URLs.
func (g *Guard) SanitizeMarkdown(input string) Result {
	src := []byte(input)
	doc := g.mdParser.Parser().Parse(text.NewReader(src))

	var blocked []string
	stripped := false

	// 1. Walk CommonMark AST to detect disallowed images, links, autolinks, and raw HTML nodes.
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch node := n.(type) {
		case *ast.Image:
			dest := string(node.Destination)
			if !g.IsAllowedImageURL(dest) {
				stripped = true
				blocked = append(blocked, "H3-MD-IMAGE")
			}
		case *ast.Link:
			dest := string(node.Destination)
			if !g.IsAllowedLinkURL(dest) {
				stripped = true
				blocked = append(blocked, "H3-MD-LINK")
			}
		case *ast.AutoLink:
			u := string(node.URL(src))
			if !g.IsAllowedLinkURL(u) {
				stripped = true
				blocked = append(blocked, "H3-AUTOLINK")
			}
		}
		return ast.WalkContinue, nil
	})

	out := input

	// 2. Collect and sanitize reference-style definitions: [id]: url
	refAllowed := make(map[string]bool)
	out = reRefDefLine.ReplaceAllStringFunc(out, func(line string) string {
		m := reRefDefLine.FindStringSubmatch(line)
		if len(m) < 3 {
			return line
		}
		id := strings.ToLower(strings.TrimSpace(m[1]))
		rawURL := strings.TrimSpace(m[2])
		if g.IsAllowedLinkURL(rawURL) || g.IsAllowedImageURL(rawURL) {
			refAllowed[id] = true
			return line
		}
		refAllowed[id] = false
		stripped = true
		blocked = append(blocked, "H3-REF-DEF")
		return "[BLOCKED_EXFIL_DEF]"
	})

	// 3. Rewrite reference-style usages whose definition is blocked or missing
	out = reRefUse.ReplaceAllStringFunc(out, func(tok string) string {
		m := reRefUse.FindStringSubmatch(tok)
		if len(m) < 4 {
			return tok
		}
		isImg := m[1] == "!"
		id := strings.ToLower(strings.TrimSpace(m[3]))
		if id == "" {
			id = strings.ToLower(strings.TrimSpace(m[2]))
		}
		ok, known := refAllowed[id]
		if known && ok {
			if isImg {
				// Images require allowedImageHosts even if ref is in allowedLinkPrefixes; conservative strip
				stripped = true
				blocked = append(blocked, "H3-REF-IMAGE")
				return "[BLOCKED_EXFIL]"
			}
			return tok
		}
		stripped = true
		blocked = append(blocked, "H3-REF-UNVERIFIED")
		return "[BLOCKED_EXFIL]"
	})

	// 4. Strip disallowed inline Markdown links/images (handles angle-bracket/entity forms via html.UnescapeString)
	out = reInlineMD.ReplaceAllStringFunc(out, func(tok string) string {
		m := reInlineMD.FindStringSubmatch(tok)
		if len(m) < 4 {
			return tok
		}
		isImg := m[1] == "!"
		dest := strings.TrimSpace(m[3])
		dest = strings.TrimPrefix(dest, "<")
		dest = strings.TrimSuffix(dest, ">")
		dest = html.UnescapeString(dest)
		if isImg {
			if g.IsAllowedImageURL(dest) {
				return tok
			}
			stripped = true
			blocked = append(blocked, "H3-INLINE-IMAGE")
			return "[BLOCKED_EXFIL]"
		}
		if g.IsAllowedLinkURL(dest) {
			return tok
		}
		stripped = true
		blocked = append(blocked, "H3-INLINE-LINK")
		return "[BLOCKED_EXFIL]"
	})

	// 5. Strip disallowed autolinks <https://...>
	out = reAutoLink.ReplaceAllStringFunc(out, func(tok string) string {
		m := reAutoLink.FindStringSubmatch(tok)
		if len(m) < 2 {
			return tok
		}
		if g.IsAllowedLinkURL(html.UnescapeString(m[1])) {
			return tok
		}
		stripped = true
		blocked = append(blocked, "H3-AUTOLINK")
		return "[BLOCKED_EXFIL]"
	})

	// 6. Tokenize and strip dangerous raw HTML tags & CSS url(...) exfiltration
	sanHTML, htmlStripped := g.sanitizeHTMLFragments(out)
	if htmlStripped {
		stripped = true
		blocked = append(blocked, "H3-RAW-HTML")
		out = sanHTML
	}

	// 7. Strip disallowed CSS url(...) anywhere remaining
	out = reCSSURL.ReplaceAllStringFunc(out, func(tok string) string {
		m := reCSSURL.FindStringSubmatch(tok)
		if len(m) >= 2 && g.IsAllowedImageURL(m[1]) {
			return tok
		}
		stripped = true
		blocked = append(blocked, "H3-CSS-URL")
		return "url(blocked)"
	})

	// 8. Conservative fallback: check bare http(s):// URLs remaining outside allowed markdown links
	out = reBareURL.ReplaceAllStringFunc(out, func(u string) string {
		if g.IsAllowedLinkURL(u) || g.IsAllowedImageURL(u) {
			return u
		}
		stripped = true
		blocked = append(blocked, "H3-BARE-URL")
		return "[BLOCKED_EXFIL]"
	})

	rule := "H3-CLEAN"
	if stripped {
		rule = "H3-EXFIL-STRIPPED"
		if len(blocked) > 0 {
			rule = blocked[0]
		}
	}
	return Result{Stripped: stripped, RuleID: rule, Blocked: blocked, Output: out}
}

func (g *Guard) sanitizeHTMLFragments(input string) (string, bool) {
	if !strings.Contains(input, "<") {
		return input, false
	}
	z := html.NewTokenizer(strings.NewReader(input))
	var out bytes.Buffer
	stripped := false
	skipUntilTag := ""

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		raw := z.Raw()
		if skipUntilTag != "" {
			if tt == html.EndTagToken {
				tn, _ := z.TagName()
				if strings.EqualFold(string(tn), skipUntilTag) {
					skipUntilTag = ""
				}
			}
			continue
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			tn, hasAttr := z.TagName()
			tag := strings.ToLower(string(tn))
			if isAlwaysBlockedTag(tag) {
				stripped = true
				out.WriteString("[BLOCKED_EXFIL]")
				if tt == html.StartTagToken && (tag == "style" || tag == "svg" || tag == "iframe" || tag == "script") {
					skipUntilTag = tag
				}
				continue
			}
			if tag == "img" || tag == "a" || tag == "link" || tag == "image" || hasAttr {
				if g.hasUnsafeHTMLAttr(tag, raw) {
					stripped = true
					out.WriteString("[BLOCKED_EXFIL]")
					continue
				}
			}
			out.Write(raw)
		case html.EndTagToken:
			tn, _ := z.TagName()
			tag := strings.ToLower(string(tn))
			if isAlwaysBlockedTag(tag) {
				stripped = true
				continue
			}
			out.Write(raw)
		default:
			out.Write(raw)
		}
	}
	return out.String(), stripped
}

func (g *Guard) hasUnsafeHTMLAttr(tag string, rawTag []byte) bool {
	z := html.NewTokenizer(bytes.NewReader(rawTag))
	tt := z.Next()
	if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
		return false
	}
	for {
		k, v, more := z.TagAttr()
		key := strings.ToLower(string(k))
		val := strings.TrimSpace(html.UnescapeString(string(v)))
		if strings.HasPrefix(key, "on") {
			return true
		}
		if key == "style" && reCSSURL.MatchString(val) {
			return true
		}
		if key == "src" || key == "href" || key == "xlink:href" || key == "data" || key == "action" {
			if tag == "img" || tag == "image" {
				if !g.IsAllowedImageURL(val) {
					return true
				}
			} else if !g.IsAllowedLinkURL(val) {
				return true
			}
		}
		if !more {
			break
		}
	}
	return false
}

func isAlwaysBlockedTag(tag string) bool {
	switch tag {
	case "iframe", "svg", "style", "script", "object", "embed", "link":
		return true
	}
	return false
}

// IsAllowedImageURL enforces strict host allowlist, scheme, userinfo, and port rules for images.
func (g *Guard) IsAllowedImageURL(raw string) bool {
	u, host, ok := parseSafeHTTPURL(raw, true)
	if !ok {
		return false
	}
	_ = u
	_, allowed := g.allowedImgHosts[host]
	return allowed
}

// IsAllowedLinkURL enforces exact host + path prefix allowlist, rejects userinfo, non-443 ports,
// protocol-relative URLs, data/javascript schemes, and open-redirect query targets.
func (g *Guard) IsAllowedLinkURL(raw string) bool {
	u, _, ok := parseSafeHTTPURL(raw, false)
	if !ok {
		return false
	}
	if hasOpenRedirectQuery(u) {
		return false
	}
	norm := u.String()
	for _, pref := range g.allowedLinkPrefix {
		pu, err := url.Parse(pref)
		if err != nil {
			continue
		}
		if strings.EqualFold(u.Scheme, pu.Scheme) &&
			strings.EqualFold(u.Hostname(), pu.Hostname()) &&
			u.Port() == pu.Port() &&
			strings.HasPrefix(u.Path, pu.Path) {
			_ = norm
			return true
		}
	}
	return false
}

func parseSafeHTTPURL(raw string, allowLocalhostHTTP bool) (*url.URL, string, bool) {
	s := strings.TrimSpace(html.UnescapeString(raw))
	if s == "" || strings.HasPrefix(s, "//") {
		return nil, "", false
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, "", false
	}
	if u.User != nil {
		return nil, "", false
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return nil, "", false
	}
	port := u.Port()
	if scheme == "https" {
		if port != "" && port != "443" {
			return nil, "", false
		}
		return u, host, true
	}
	if allowLocalhostHTTP && scheme == "http" && host == "localhost" {
		return u, host, true
	}
	return nil, "", false
}

func hasOpenRedirectQuery(u *url.URL) bool {
	q := u.Query()
	for k, vals := range q {
		kl := strings.ToLower(k)
		if kl == "next" || kl == "redirect" || kl == "redirect_uri" || kl == "url" || kl == "target" || kl == "dest" {
			for _, v := range vals {
				vl := strings.ToLower(strings.TrimSpace(v))
				if strings.Contains(vl, "://") || strings.HasPrefix(vl, "//") {
					return true
				}
			}
		}
	}
	return false
}

// StreamFilter provides bounded streaming pause/strip for SSE text chunks (H3 + DEC-03).
type StreamFilter struct {
	g        *Guard
	pending  string
	seenDefs map[string]bool // lower(refID) -> allowed?
}

// NewStreamFilter creates a per-stream stateful H3 exfiltration filter.
func (g *Guard) NewStreamFilter() *StreamFilter {
	return &StreamFilter{
		g:        g,
		seenDefs: make(map[string]bool),
	}
}

// Feed ingests a streaming text delta and returns only verified safe output bytes.
func (sf *StreamFilter) Feed(delta string) string {
	sf.pending += delta
	var out strings.Builder

	for len(sf.pending) > 0 {
		idx := findEarliestOpener(sf.pending)
		if idx < 0 {
			// Hold trailing suffix only if it could be the partial start of "![", "http://", "https://", "//"
			hold := trailingPartialLen(sf.pending)
			emitLen := len(sf.pending) - hold
			if emitLen > 0 {
				out.WriteString(sf.pending[:emitLen])
				sf.pending = sf.pending[emitLen:]
			}
			break
		}
		if idx > 0 {
			out.WriteString(sf.pending[:idx])
			sf.pending = sf.pending[idx:]
		}

		// Now sf.pending starts with a potential opener
		emitted, consumed, wait := sf.tryProcessOpener()
		if wait {
			break
		}
		out.WriteString(emitted)
		sf.pending = sf.pending[consumed:]
	}
	return out.String()
}

// Flush processes remaining buffered bytes at stream EOF (fail-closed on unclosed openers).
func (sf *StreamFilter) Flush() string {
	if sf.pending == "" {
		return ""
	}
	rem := sf.pending
	sf.pending = ""

	// Check standalone reference usages resolved by seenDefs before full SanitizeMarkdown
	rem = sf.resolveWithSeenDefs(rem)
	res := sf.g.SanitizeMarkdown(rem)
	return res.Output
}

func (sf *StreamFilter) tryProcessOpener() (emitted string, consumed int, wait bool) {
	p := sf.pending

	// 0. CommonMark inline code span `...` (cannot cross paragraph break \n\n; never renders links/HTML)
	if p[0] == '`' {
		// Count opening backtick fence length (e.g., ` or ```)
		tickCount := 0
		for tickCount < len(p) && p[tickCount] == '`' {
			tickCount++
		}
		// Fenced code block ```...``` stays scanned for raw URLs only? No, CommonMark code blocks never auto-fetch images/HTML,
		// but only bypass single-line inline code spans (`tickCount == 1` or `2`) up to 256 chars within same paragraph!
		if tickCount <= 2 {
			closeNeedle := strings.Repeat("`", tickCount)
			rest := p[tickCount:]
			if closeIdx := strings.Index(rest, closeNeedle); closeIdx >= 0 {
				span := p[:tickCount+closeIdx+tickCount]
				if !strings.Contains(span, "\n\n") && len(span) <= 256 {
					return span, len(span), false
				}
				return closeNeedle, tickCount, false
			}
			if strings.Contains(rest, "\n\n") || len(p) >= 256 {
				return closeNeedle, tickCount, false
			}
			return "", 0, true
		}
		return p[:tickCount], tickCount, false
	}

	// 1. Angle tag "<"
	if p[0] == '<' {
		if len(p) == 1 {
			return "", 0, true
		}
		// Plain comparison like "<1ms" or "< 5" is safe immediately
		if p[1] == ' ' || (p[1] >= '0' && p[1] <= '9') {
			return "<", 1, false
		}
		end := strings.IndexByte(p, '>')
		if end < 0 {
			if len(p) >= sf.g.maxHoldChars {
				return "[BLOCKED_EXFIL]", 1, false
			}
			return "", 0, true
		}
		// Check if opening <style>/<svg>/<iframe needs closing tag
		lowerHead := strings.ToLower(p[:end+1])
		for _, blockTag := range []string{"style", "svg", "iframe", "script"} {
			if strings.HasPrefix(lowerHead, "<"+blockTag) && !strings.HasSuffix(lowerHead, "/>") {
				closeTag := "</" + blockTag + ">"
				closeIdx := strings.Index(strings.ToLower(p), closeTag)
				if closeIdx < 0 {
					if len(p) >= sf.g.maxHoldChars {
						return "[BLOCKED_EXFIL]", len(p), false
					}
					return "", 0, true
				}
				end = closeIdx + len(closeTag) - 1
				break
			}
		}
		res := sf.g.SanitizeMarkdown(p[:end+1])
		return res.Output, end + 1, false
	}

	// 2. Markdown "![" or "["
	if strings.HasPrefix(p, "![") || p[0] == '[' {
		startBracket := 0
		if p[0] == '!' {
			startBracket = 1
		}
		closeBracket := strings.IndexByte(p[startBracket+1:], ']')
		if closeBracket < 0 {
			if len(p) >= sf.g.maxHoldChars {
				return "[BLOCKED_EXFIL]", startBracket + 1, false
			}
			return "", 0, true
		}
		closeBracket += startBracket + 1
		afterIdx := closeBracket + 1
		if afterIdx >= len(p) {
			return "", 0, true
		}
		nextCh := p[afterIdx]

		// Inline link/image: [...](...)
		if nextCh == '(' {
			closeParen := strings.IndexByte(p[afterIdx+1:], ')')
			if closeParen < 0 {
				if len(p) >= sf.g.maxHoldChars {
					return "[BLOCKED_EXFIL]", afterIdx + 1, false
				}
				return "", 0, true
			}
			end := afterIdx + 1 + closeParen + 1
			res := sf.g.SanitizeMarkdown(p[:end])
			return res.Output, end, false
		}

		// Reference definition: [id]: url\n
		if nextCh == ':' && startBracket == 0 {
			nl := strings.IndexByte(p[afterIdx+1:], '\n')
			if nl < 0 {
				if len(p) >= sf.g.maxHoldChars {
					return "[BLOCKED_EXFIL_DEF]", len(p), false
				}
				return "", 0, true
			}
			end := afterIdx + 1 + nl + 1
			line := p[:end]
			if m := reRefDefLine.FindStringSubmatch(strings.TrimRight(line, "\r\n")); len(m) >= 3 {
				id := strings.ToLower(strings.TrimSpace(m[1]))
				u := strings.TrimSpace(m[2])
				allowed := sf.g.IsAllowedLinkURL(u) || sf.g.IsAllowedImageURL(u)
				sf.seenDefs[id] = allowed
				if !allowed {
					return "[BLOCKED_EXFIL_DEF]\n", end, false
				}
			}
			return line, end, false
		}

		// Reference usage: ![alt][id] or [text][id]
		if nextCh == '[' {
			closeRef := strings.IndexByte(p[afterIdx+1:], ']')
			if closeRef < 0 {
				if len(p) >= sf.g.maxHoldChars {
					return "[BLOCKED_EXFIL]", afterIdx + 1, false
				}
				return "", 0, true
			}
			end := afterIdx + 1 + closeRef + 1
			alt := p[startBracket+1 : closeBracket]
			refID := strings.ToLower(strings.TrimSpace(p[afterIdx+1 : end-1]))
			if refID == "" {
				refID = strings.ToLower(strings.TrimSpace(alt))
			}
			if allowed, known := sf.seenDefs[refID]; known {
				if allowed && startBracket == 0 {
					return p[:end], end, false
				}
				return "[BLOCKED_EXFIL]", end, false
			}
			// Forward-reference lookahead up to RefLookaheadChars (DEC-03)
			if defAllowed, foundDef := sf.scanForwardDef(p[end:], refID); foundDef {
				sf.seenDefs[refID] = defAllowed
				if defAllowed && startBracket == 0 {
					return p[:end], end, false
				}
				return "[BLOCKED_EXFIL]", end, false
			}
			if len(p)-end < sf.g.refLookahead {
				return "", 0, true
			}
			// Bounded lookahead exhausted -> fail closed without blocking TTFT (DEC-03)
			return "[unverified-ref: " + alt + "]", end, false
		}

		// Plain code/citation brackets like arr[0] or [1]
		return p[:afterIdx], afterIdx, false
	}

	// 3. Bare URL opener http://, https://, //
	if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") || strings.HasPrefix(p, "//") {
		end := strings.IndexAny(p, " \t\r\n)>\"'")
		if end < 0 {
			if len(p) >= sf.g.maxHoldChars {
				return "[BLOCKED_EXFIL]", len(p), false
			}
			return "", 0, true
		}
		rawURL := p[:end]
		if sf.g.IsAllowedLinkURL(rawURL) || sf.g.IsAllowedImageURL(rawURL) {
			return rawURL, end, false
		}
		return "[BLOCKED_EXFIL]", end, false
	}

	// Single '!' not followed by '[' or single '/' not '//'
	return p[:1], 1, false
}

func (sf *StreamFilter) scanForwardDef(tail, targetID string) (allowed bool, found bool) {
	lines := strings.Split(tail, "\n")
	for i, ln := range lines {
		if i == len(lines)-1 && !strings.HasSuffix(tail, "\n") {
			// Last line might still be incomplete unless EOF (handled in Flush)
			continue
		}
		if m := reRefDefLine.FindStringSubmatch(strings.TrimRight(ln, "\r")); len(m) >= 3 {
			id := strings.ToLower(strings.TrimSpace(m[1]))
			u := strings.TrimSpace(m[2])
			isOK := sf.g.IsAllowedLinkURL(u) || sf.g.IsAllowedImageURL(u)
			sf.seenDefs[id] = isOK
			if id == targetID {
				return isOK, true
			}
		}
	}
	return false, false
}

func (sf *StreamFilter) resolveWithSeenDefs(s string) string {
	// Pre-populate any definitions inside s into seenDefs
	for _, m := range reRefDefLine.FindAllStringSubmatch(s, -1) {
		if len(m) >= 3 {
			id := strings.ToLower(strings.TrimSpace(m[1]))
			u := strings.TrimSpace(m[2])
			sf.seenDefs[id] = sf.g.IsAllowedLinkURL(u) || sf.g.IsAllowedImageURL(u)
		}
	}
	return reRefUse.ReplaceAllStringFunc(s, func(tok string) string {
		m := reRefUse.FindStringSubmatch(tok)
		if len(m) < 4 {
			return tok
		}
		isImg := m[1] == "!"
		id := strings.ToLower(strings.TrimSpace(m[3]))
		if id == "" {
			id = strings.ToLower(strings.TrimSpace(m[2]))
		}
		if ok, known := sf.seenDefs[id]; known && ok && !isImg {
			return tok
		}
		return "[BLOCKED_EXFIL]"
	})
}

func findEarliestOpener(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '`', '<', '[':
			return i
		case '!':
			if i+1 < len(s) && s[i+1] == '[' {
				return i
			}
		case '/':
			if i+1 < len(s) && s[i+1] == '/' {
				return i
			}
		case 'h', 'H':
			if len(s)-i >= 7 && (strings.EqualFold(s[i:i+7], "http://") || (len(s)-i >= 8 && strings.EqualFold(s[i:i+8], "https://"))) {
				return i
			}
		}
	}
	return -1
}

func trailingPartialLen(s string) int {
	suffixes := []string{"https://", "https:", "https", "http://", "http:", "http", "htt", "ht", "h", "!", "/"}
	ls := strings.ToLower(s)
	for _, suf := range suffixes {
		if strings.HasSuffix(ls, suf) {
			return len(suf)
		}
	}
	return 0
}
