// Package policy loads, validates, and atomically swaps YAML firewall policies.
package policy

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

// Mode represents global enforcement state.
type Mode string

const (
	ModeEnforce Mode = "ENFORCE"
	ModeShadow  Mode = "SHADOW"
)

const (
	CritFailClosed      = "FAIL_CLOSED"
	CritBoundedFailOpen = "BOUNDED_FAIL_OPEN"
)

// Policy captures deterministic engine, streaming, and control rules.
type Policy struct {
	Version  string         `yaml:"version" json:"version"`
	PolicyID string         `yaml:"policy_id" json:"policy_id"`
	Mode     Mode           `yaml:"mode" json:"mode"`
	Budgets  BudgetsConfig  `yaml:"budgets" json:"budgets"`
	Stream   StreamConfig   `yaml:"stream" json:"stream"`
	Controls ControlsConfig `yaml:"controls" json:"controls"`
}

type BudgetsConfig struct {
	MaxRequestBytes         int `yaml:"max_request_bytes" json:"max_request_bytes"`
	MaxJSONDepth            int `yaml:"max_json_depth" json:"max_json_depth"`
	MaxDecodeDepth          int `yaml:"max_decode_depth" json:"max_decode_depth"`
	MaxDecodeExpansionRatio int `yaml:"max_decode_expansion_ratio" json:"max_decode_expansion_ratio"`
	HotPathBudgetMS         int `yaml:"hot_path_budget_ms" json:"hot_path_budget_ms"`
}

type StreamConfig struct {
	SlidingWindowChars      int `yaml:"sliding_window_chars" json:"sliding_window_chars"`
	MaxToolCallBytes        int `yaml:"max_tool_call_bytes" json:"max_tool_call_bytes"`
	MaxParallelToolCalls    int `yaml:"max_parallel_tool_calls" json:"max_parallel_tool_calls"`
	MaxTotalToolBufferBytes int `yaml:"max_total_tool_buffer_bytes" json:"max_total_tool_buffer_bytes"`
	ToolBufferIdleTimeoutMS int `yaml:"tool_buffer_idle_timeout_ms" json:"tool_buffer_idle_timeout_ms"`
	ExfilHoldMaxChars       int `yaml:"exfil_hold_max_chars" json:"exfil_hold_max_chars"`
}

type ControlsConfig struct {
	Allowlist         AllowlistConfig         `yaml:"allowlist" json:"allowlist"`
	Lookalike         LookalikeConfig         `yaml:"lookalike" json:"lookalike"`
	ArgInject         BasicSecurityConfig     `yaml:"arginject" json:"arginject"`
	SSRF              SSRFConfig              `yaml:"ssrf" json:"ssrf"`
	SecretFlow        SecretFlowConfig        `yaml:"secretflow" json:"secretflow"`
	WriteGate         WriteGateConfig         `yaml:"writegate" json:"writegate"`
	Sanitizer         SanitizerConfig         `yaml:"sanitizer" json:"sanitizer"`
	CircuitBreaker    CircuitBreakerConfig    `yaml:"circuitbreaker" json:"circuitbreaker"`
	CanaryRisk        CanaryRiskConfig        `yaml:"canaryrisk" json:"canaryrisk"`
	Exfil             ExfilConfig             `yaml:"exfil" json:"exfil"`
	TelemetryExporter TelemetryExporterConfig `yaml:"telemetry_exporter" json:"telemetry_exporter"`
}

type BasicSecurityConfig struct {
	Criticality string `yaml:"criticality" json:"criticality"`
}

type AllowlistConfig struct {
	Criticality       string            `yaml:"criticality" json:"criticality"`
	AllowedTools      []string          `yaml:"allowed_tools" json:"allowed_tools"`
	Capabilities      map[string]string `yaml:"capabilities" json:"capabilities"`
	PinsManifestPath  string            `yaml:"pins_manifest_path" json:"pins_manifest_path"`
}

type LookalikeConfig struct {
	Criticality     string `yaml:"criticality" json:"criticality"`
	MaxEditDistance int    `yaml:"max_edit_distance" json:"max_edit_distance"`
}

type SSRFConfig struct {
	Criticality         string   `yaml:"criticality" json:"criticality"`
	AllowedPorts        []int    `yaml:"allowed_ports" json:"allowed_ports"`
	AllowedDomains      []string `yaml:"allowed_domains" json:"allowed_domains"`
	MaxSubdomainLength  int      `yaml:"max_subdomain_length" json:"max_subdomain_length"`
	DenyRedirectsOnAuth bool     `yaml:"deny_redirects_on_auth" json:"deny_redirects_on_auth"`
	MaxRedirects        int      `yaml:"max_redirects" json:"max_redirects"`
}

type SecretFlowConfig struct {
	Criticality      string  `yaml:"criticality" json:"criticality"`
	EntropyThreshold float64 `yaml:"entropy_threshold" json:"entropy_threshold"`
}

type WriteGateConfig struct {
	Criticality    string `yaml:"criticality" json:"criticality"`
	HITLTTLSeconds int    `yaml:"hitl_ttl_seconds" json:"hitl_ttl_seconds"`
}

type SanitizerConfig struct {
	Criticality             string  `yaml:"criticality" json:"criticality"`
	InjectionScoreThreshold float64 `yaml:"injection_score_threshold" json:"injection_score_threshold"`
	SpotlightingMode        string  `yaml:"spotlighting_mode" json:"spotlighting_mode"`
}

type CircuitBreakerConfig struct {
	Criticality        string `yaml:"criticality" json:"criticality"`
	MaxToolCallsPerTurn int   `yaml:"max_tool_calls_per_turn" json:"max_tool_calls_per_turn"`
	MaxDuplicateCalls  int    `yaml:"max_duplicate_calls" json:"max_duplicate_calls"`
	MaxToolOutputBytes int    `yaml:"max_tool_output_bytes" json:"max_tool_output_bytes"`
}

type CanaryRiskConfig struct {
	Criticality        string `yaml:"criticality" json:"criticality"`
	RiskBlockThreshold int    `yaml:"risk_block_threshold" json:"risk_block_threshold"`
}

type ExfilConfig struct {
	Criticality         string   `yaml:"criticality" json:"criticality"`
	AllowedImageHosts   []string `yaml:"allowed_image_hosts" json:"allowed_image_hosts"`
	AllowedLinkPrefixes []string `yaml:"allowed_link_prefixes" json:"allowed_link_prefixes"`
}

type TelemetryExporterConfig struct {
	Criticality       string `yaml:"criticality" json:"criticality"`
	TimeoutMS         int    `yaml:"timeout_ms" json:"timeout_ms"`
	LocalRateLimitRPS int    `yaml:"local_rate_limit_rps" json:"local_rate_limit_rps"`
}

// LoadFile reads, parses, and strictly validates a YAML policy file.
func LoadFile(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %s: %w", path, err)
	}
	return ParseBytes(b)
}

// ParseBytes parses and validates YAML policy bytes.
func ParseBytes(b []byte) (*Policy, error) {
	var p Policy
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("policy: unmarshal yaml: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate enforces structural caps and guarantees security controls are FAIL_CLOSED (H6).
func (p *Policy) Validate() error {
	if p == nil {
		return errors.New("policy: nil policy")
	}
	if p.PolicyID == "" || p.Version == "" {
		return errors.New("policy: version and policy_id are required")
	}
	if p.Mode != ModeEnforce && p.Mode != ModeShadow {
		return fmt.Errorf("policy: invalid mode %q", p.Mode)
	}
	if p.Budgets.MaxRequestBytes <= 0 || p.Budgets.MaxJSONDepth <= 0 || p.Budgets.MaxDecodeDepth <= 0 || p.Budgets.HotPathBudgetMS <= 0 {
		return errors.New("policy: all budget caps must be > 0")
	}
	if p.Stream.SlidingWindowChars < 16 || p.Stream.MaxToolCallBytes <= 0 || p.Stream.MaxParallelToolCalls <= 0 || p.Stream.ExfilHoldMaxChars <= 0 {
		return errors.New("policy: invalid stream caps")
	}
	securityCrits := map[string]string{
		"allowlist":      p.Controls.Allowlist.Criticality,
		"lookalike":      p.Controls.Lookalike.Criticality,
		"arginject":      p.Controls.ArgInject.Criticality,
		"ssrf":           p.Controls.SSRF.Criticality,
		"secretflow":     p.Controls.SecretFlow.Criticality,
		"writegate":      p.Controls.WriteGate.Criticality,
		"sanitizer":      p.Controls.Sanitizer.Criticality,
		"circuitbreaker": p.Controls.CircuitBreaker.Criticality,
		"canaryrisk":     p.Controls.CanaryRisk.Criticality,
		"exfil":          p.Controls.Exfil.Criticality,
	}
	for name, crit := range securityCrits {
		if crit != CritFailClosed {
			return fmt.Errorf("policy: security control %s must be %s (got %q)", name, CritFailClosed, crit)
		}
	}
	if p.Controls.TelemetryExporter.Criticality != "" &&
		p.Controls.TelemetryExporter.Criticality != CritBoundedFailOpen &&
		p.Controls.TelemetryExporter.Criticality != CritFailClosed {
		return fmt.Errorf("policy: invalid telemetry_exporter criticality %q", p.Controls.TelemetryExporter.Criticality)
	}
	if p.Controls.TelemetryExporter.TimeoutMS < 0 || p.Controls.TelemetryExporter.TimeoutMS > 10 {
		return errors.New("policy: telemetry_exporter timeout_ms must be in [0, 10]")
	}
	return nil
}

// Store provides lock-free atomic reads and validated zero-downtime hot swaps.
type Store struct {
	current atomic.Pointer[Policy]
}

// NewStore initializes a Store with a validated Policy.
func NewStore(initial *Policy) *Store {
	s := &Store{}
	s.current.Store(initial)
	return s
}

// Get returns the active policy snapshot.
func (s *Store) Get() *Policy {
	return s.current.Load()
}

// Swap validates and atomically activates a new policy.
func (s *Store) Swap(next *Policy) error {
	if err := next.Validate(); err != nil {
		return err
	}
	s.current.Store(next)
	return nil
}
