// Package arginject implements Control 3: pre-parse caps, recursive JSON tree inspection, RE2 argument injection scanning, and strict schema validation.
package arginject

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/registry"
)

// Schema defines strict flat or top-level object property types and required keys.
type Schema struct {
	Required   []string          `json:"required"`
	Properties map[string]string `json:"properties"`
}

// Result captures the deterministic scan decision.
type Result struct {
	Allowed bool   `json:"allowed"`
	RuleID  string `json:"rule_id"`
	Reason  string `json:"reason,omitempty"`
}

// Guard scans JSON tool arguments using linear-time RE2 patterns and strict structural caps.
type Guard struct {
	maxDepth       int
	maxBytes       int
	maxDecodeDepth int
}

var (
	rePathTraversal = regexp.MustCompile(`(?i)(\.\./|\.\.\\|%2e%2e|%252e|\.\.%2f|\.\.%5c)`)
	reShellInject   = regexp.MustCompile(`(?i)(\$\(|` + "`" + `|;\s*(cat|ls|rm|sh|bash|zsh|curl|wget|nc|python|perl|ruby|id|whoami|uname)\b|\|\s*(sh|bash|curl|wget|nc|python|cat|id)\b|&&\s*(cat|rm|sh|bash|curl|wget|id|whoami)\b|\|\|\s*(cat|rm|sh|bash|curl|wget|id|whoami)\b)`)
	reSQLInject     = regexp.MustCompile(`(?i)(\bunion\s+(all\s+)?select\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|"\s*or\s*"?\d+"?\s*=\s*"?\d+|;\s*(drop|delete|truncate|alter|insert|update)\s+(table|from|into)\b|\bexec(\s|\()+xp_)`)
	reSQLComment    = regexp.MustCompile(`/\*[^*]*\*+(?:[^/*][^*]*\*+)*/`)
)

// New constructs an Argument Injection guard.
func New(maxDepth, maxBytes, maxDecodeDepth int) *Guard {
	if maxDepth <= 0 {
		maxDepth = 16
	}
	if maxBytes <= 0 {
		maxBytes = 262144
	}
	if maxDecodeDepth <= 0 {
		maxDecodeDepth = 3
	}
	return &Guard{maxDepth: maxDepth, maxBytes: maxBytes, maxDecodeDepth: maxDecodeDepth}
}

func (g *Guard) ID() string                      { return "arginject" }
func (g *Guard) Category() registry.Category     { return registry.CategorySecurity }
func (g *Guard) Criticality() registry.Criticality { return registry.FailClosed }
func (g *Guard) Timeout() time.Duration          { return 5 * time.Millisecond }
func (g *Guard) Check(_ context.Context) error   { return nil }

// ScanJSON validates pre-parse caps, JSON syntax, optional schema, and scans every key and string leaf.
func (g *Guard) ScanJSON(raw []byte, schema *Schema) Result {
	if len(raw) > g.maxBytes {
		return Result{Allowed: false, RuleID: "H6-OVERSIZE-PAYLOAD", Reason: fmt.Sprintf("payload exceeds %d bytes", g.maxBytes)}
	}
	if err := checkJSONDepth(raw, g.maxDepth); err != nil {
		return Result{Allowed: false, RuleID: "C3-JSON-DEPTH-EXCEEDED", Reason: err.Error()}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return Result{Allowed: false, RuleID: "C3-MALFORMED-JSON", Reason: err.Error()}
	}
	// Reject trailing garbage after the first JSON value
	if extra := dec.More(); extra {
		return Result{Allowed: false, RuleID: "C3-MALFORMED-JSON", Reason: "unexpected trailing tokens"}
	}
	if schema != nil {
		if err := validateSchema(root, schema); err != nil {
			return Result{Allowed: false, RuleID: "C3-SCHEMA-VIOLATION", Reason: err.Error()}
		}
	}
	if rule, reason := g.walkValue(root, 0); rule != "" {
		return Result{Allowed: false, RuleID: rule, Reason: reason}
	}
	return Result{Allowed: true, RuleID: "C3-ALLOW"}
}

func (g *Guard) walkValue(v any, depth int) (string, string) {
	if depth > g.maxDepth {
		return "C3-JSON-DEPTH-EXCEEDED", "JSON nesting depth exceeded"
	}
	switch val := v.(type) {
	case string:
		return g.scanString(val)
	case map[string]any:
		for k, elem := range val {
			if rule, reason := g.scanString(k); rule != "" {
				return rule, reason
			}
			if rule, reason := g.walkValue(elem, depth+1); rule != "" {
				return rule, reason
			}
		}
	case []any:
		for _, elem := range val {
			if rule, reason := g.walkValue(elem, depth+1); rule != "" {
				return rule, reason
			}
		}
	}
	return "", ""
}

func (g *Guard) scanString(s string) (string, string) {
	cur := s
	for i := 0; i <= g.maxDecodeDepth; i++ {
		if strings.IndexByte(cur, 0) >= 0 {
			return "C3-NULL-BYTE", "null byte detected in argument"
		}
		if rePathTraversal.MatchString(cur) {
			return "C3-PATH-TRAVERSAL", "path traversal sequence detected"
		}
		if reShellInject.MatchString(cur) {
			return "C3-SHELL-INJECT", "shell injection metacharacter detected"
		}
		decommented := cur
		if strings.Contains(cur, "/*") && strings.Contains(cur, "*/") {
			decommented = reSQLComment.ReplaceAllString(cur, " ")
		}
		if reSQLInject.MatchString(decommented) {
			return "C3-SQL-INJECT", "SQL injection pattern detected"
		}
		decoded := decodePercentLenient(cur)
		if decoded == cur {
			break
		}
		cur = decoded
	}
	return "", ""
}

func decodePercentLenient(s string) string {
	if strings.IndexByte(s, '%') < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func checkJSONDepth(raw []byte, maxDepth int) error {
	depth := 0
	inString := false
	escaped := false
	for _, b := range raw {
		if inString {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if b == '"' {
				inString = false
			}
			continue
		}
		switch b {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return fmt.Errorf("JSON depth %d exceeds max %d", depth, maxDepth)
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return nil
}

func validateSchema(root any, schema *Schema) error {
	obj, ok := root.(map[string]any)
	if !ok {
		return errors.New("root arguments must be a JSON object")
	}
	for _, req := range schema.Required {
		if _, exists := obj[req]; !exists {
			return fmt.Errorf("missing required property %q", req)
		}
	}
	if len(schema.Properties) > 0 {
		for k, v := range obj {
			wantType, allowed := schema.Properties[k]
			if !allowed {
				return fmt.Errorf("unexpected property %q", k)
			}
			if !matchesJSONType(v, wantType) {
				return fmt.Errorf("property %q expected type %s", k, wantType)
			}
		}
	}
	return nil
}

func matchesJSONType(v any, want string) bool {
	switch want {
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "number":
		_, ok := v.(json.Number)
		return ok
	case "integer":
		num, ok := v.(json.Number)
		if !ok {
			return false
		}
		_, err := num.Int64()
		return err == nil
	case "array":
		_, ok := v.([]any)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	default:
		return false
	}
}
