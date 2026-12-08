// Package stream implements H1 buffered tool-call inspection for OpenAI and Anthropic SSE streams,
// paired with sliding-window secret/canary redaction and H3 Markdown exfiltration filtering.
package stream

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/canaryrisk"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/exfil"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/secretflow"
)

// Provider identifies the SSE wire format.
type Provider string

const (
	ProviderOpenAI    Provider = "openai"
	ProviderAnthropic Provider = "anthropic"
)

// ToolDecision is returned by the deterministic pipeline for an assembled tool call.
type ToolDecision struct {
	Allowed bool   `json:"allowed"`
	RuleID  string `json:"rule_id"`
	Reason  string `json:"reason,omitempty"`
}

// ToolValidator validates complete assembled tool-call JSON arguments.
type ToolValidator func(sessionID, toolName string, rawArgs []byte) ToolDecision

// Config configures H1 buffer DoS caps and stream scanners.
type Config struct {
	SlidingWindowChars  int
	MaxToolCallBytes    int
	MaxParallelCalls    int
	MaxTotalBufferBytes int
	IdleTimeout         time.Duration
	Clock               func() time.Time
	SecretFlow          *secretflow.Guard
	CanaryRisk          *canaryrisk.Guard
	Exfil               *exfil.Guard
	ToolValidator       ToolValidator
}

// Processor holds reusable stream scanner configuration.
type Processor struct {
	cfg Config
}

// NewProcessor constructs an H1/H3 SSE stream processor.
func NewProcessor(cfg Config) *Processor {
	if cfg.SlidingWindowChars <= 0 {
		cfg.SlidingWindowChars = 96
	}
	if cfg.MaxToolCallBytes <= 0 {
		cfg.MaxToolCallBytes = 65536
	}
	if cfg.MaxParallelCalls <= 0 {
		cfg.MaxParallelCalls = 8
	}
	if cfg.MaxTotalBufferBytes <= 0 {
		cfg.MaxTotalBufferBytes = 262144
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 5 * time.Second
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Processor{cfg: cfg}
}

type toolBuf struct {
	index    int
	id       string
	name     string
	args     bytes.Buffer
	lastSeen time.Time
}

// Session processes one SSE response stream for a single session.
type Session struct {
	proc       *Processor
	sessionID  string
	provider   Provider
	sseLineBuf string
	textBuf    string
	exfilSF    *exfil.StreamFilter

	tools      map[int]*toolBuf
	totalBytes int
	aborted    bool
}

// NewSession starts a stream state machine for sessionID.
func (p *Processor) NewSession(sessionID string, provider Provider) *Session {
	var esf *exfil.StreamFilter
	if p.cfg.Exfil != nil {
		esf = p.cfg.Exfil.NewStreamFilter()
	}
	return &Session{
		proc:      p,
		sessionID: sessionID,
		provider:  provider,
		exfilSF:   esf,
		tools:     make(map[int]*toolBuf),
	}
}

// ProcessChunk ingests raw SSE bytes and outputs only verified, sanitized SSE frames.
func (s *Session) ProcessChunk(chunk []byte) []byte {
	if s.aborted || len(chunk) == 0 {
		return nil
	}
	s.sseLineBuf += string(chunk)
	var out bytes.Buffer

	for {
		idx := strings.Index(s.sseLineBuf, "\n\n")
		if idx < 0 {
			break
		}
		frame := s.sseLineBuf[:idx]
		s.sseLineBuf = s.sseLineBuf[idx+2:]
		out.Write(s.handleFrame(frame))
		if s.aborted {
			break
		}
	}
	return out.Bytes()
}

// Finish flushes remaining text windows and fails closed if any tool call was left incomplete.
func (s *Session) Finish() []byte {
	if s.aborted {
		return nil
	}
	var out bytes.Buffer
	if strings.TrimSpace(s.sseLineBuf) != "" {
		frame := s.sseLineBuf
		s.sseLineBuf = ""
		out.Write(s.handleFrame(frame))
	}
	if s.aborted {
		return out.Bytes()
	}

	// Never emit partial tool calls if stream ended mid-call (H1)
	if len(s.tools) > 0 {
		s.wipeToolBuffers()
		out.Write(s.syntheticBlockFrame("H1-INCOMPLETE-TOOL-CALL", "stream ended mid-tool-call; incomplete call discarded"))
		return out.Bytes()
	}

	// Flush remaining text sliding window + exfil filter
	out.Write(s.flushText(true))
	return out.Bytes()
}

func (s *Session) handleFrame(rawFrame string) []byte {
	var dataLine string
	for _, ln := range strings.Split(rawFrame, "\n") {
		ln = strings.TrimRight(ln, "\r")
		if strings.HasPrefix(ln, "data:") {
			dataLine = strings.TrimSpace(strings.TrimPrefix(ln, "data:"))
		}
	}
	if dataLine == "" {
		return nil
	}
	if dataLine == "[DONE]" {
		if len(s.tools) > 0 {
			s.wipeToolBuffers()
			return append(s.syntheticBlockFrame("H1-INCOMPLETE-TOOL-CALL", "DONE received with incomplete tool call"), []byte("data: [DONE]\n\n")...)
		}
		flushed := s.flushText(true)
		return append(flushed, []byte("data: [DONE]\n\n")...)
	}

	if s.provider == ProviderAnthropic {
		return s.handleAnthropicData(dataLine)
	}
	return s.handleOpenAIData(dataLine)
}

func (s *Session) handleOpenAIData(dataLine string) []byte {
	var payload struct {
		Choices []struct {
			Delta struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					Index    int    `json:"index"`
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"delta"`
			FinishReason *string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(dataLine), &payload); err != nil {
		s.aborted = true
		s.wipeToolBuffers()
		return s.syntheticBlockFrame("H1-MALFORMED-SSE-JSON", "malformed provider SSE frame")
	}
	if len(payload.Choices) == 0 {
		return nil
	}
	ch := payload.Choices[0]
	var out bytes.Buffer

	if ch.Delta.Content != "" {
		s.textBuf += ch.Delta.Content
		out.Write(s.flushText(false))
		if s.aborted {
			return out.Bytes()
		}
	}

	now := s.proc.cfg.Clock()
	for _, tc := range ch.Delta.ToolCalls {
		if errFrame := s.bufferToolDelta(tc.Index, tc.ID, tc.Function.Name, tc.Function.Arguments, now); errFrame != nil {
			return append(out.Bytes(), errFrame...)
		}
	}

	if ch.FinishReason != nil {
		out.Write(s.flushText(true))
		if *ch.FinishReason == "tool_calls" && len(s.tools) > 0 {
			out.Write(s.validateAndEmitAllOpenAI())
			return out.Bytes()
		}
		if len(s.tools) > 0 {
			s.wipeToolBuffers()
			out.Write(s.syntheticBlockFrame("H1-INCOMPLETE-TOOL-CALL", "stream finished without completing tool_calls"))
			return out.Bytes()
		}
		// Emit non-tool finish frame
		out.WriteString("data: " + dataLine + "\n\n")
	}
	return out.Bytes()
}

func (s *Session) handleAnthropicData(dataLine string) []byte {
	var evt struct {
		Type         string `json:"type"`
		Index        int    `json:"index"`
		ContentBlock struct {
			Type string `json:"type"`
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"content_block"`
		Delta struct {
			Type        string `json:"type"`
			Text        string `json:"text"`
			PartialJSON string `json:"partial_json"`
		} `json:"delta"`
	}
	if err := json.Unmarshal([]byte(dataLine), &evt); err != nil {
		s.aborted = true
		s.wipeToolBuffers()
		return s.syntheticBlockFrame("H1-MALFORMED-SSE-JSON", "malformed Anthropic SSE frame")
	}

	now := s.proc.cfg.Clock()
	switch evt.Type {
	case "content_block_start":
		if evt.ContentBlock.Type == "tool_use" {
			if errFrame := s.bufferToolDelta(evt.Index, evt.ContentBlock.ID, evt.ContentBlock.Name, "", now); errFrame != nil {
				return errFrame
			}
			return nil
		}
	case "content_block_delta":
		if evt.Delta.Type == "text_delta" && evt.Delta.Text != "" {
			s.textBuf += evt.Delta.Text
			return s.flushText(false)
		}
		if evt.Delta.Type == "input_json_delta" {
			if errFrame := s.bufferToolDelta(evt.Index, "", "", evt.Delta.PartialJSON, now); errFrame != nil {
				return errFrame
			}
			return nil
		}
	case "content_block_stop":
		if tb, exists := s.tools[evt.Index]; exists {
			delete(s.tools, evt.Index)
			s.totalBytes -= tb.args.Len()
			return s.validateAndEmitAnthropic(tb)
		}
		return s.flushText(true)
	}
	return nil
}

func (s *Session) bufferToolDelta(index int, id, name, argsDelta string, now time.Time) []byte {
	tb, exists := s.tools[index]
	if !exists {
		if len(s.tools) >= s.proc.cfg.MaxParallelCalls {
			s.aborted = true
			s.wipeToolBuffers()
			return s.syntheticBlockFrame("H1-MAX-PARALLEL-CALLS", "max parallel tool calls exceeded")
		}
		tb = &toolBuf{index: index, id: id, name: name, lastSeen: now}
		s.tools[index] = tb
	} else {
		if now.Sub(tb.lastSeen) > s.proc.cfg.IdleTimeout {
			s.aborted = true
			s.wipeToolBuffers()
			return s.syntheticBlockFrame("H1-IDLE-TIMEOUT", "tool call buffer idle timeout exceeded")
		}
		tb.lastSeen = now
		if id != "" {
			tb.id = id
		}
		if name != "" {
			tb.name = name
		}
	}

	if argsDelta != "" {
		if tb.args.Len()+len(argsDelta) > s.proc.cfg.MaxToolCallBytes || s.totalBytes+len(argsDelta) > s.proc.cfg.MaxTotalBufferBytes {
			s.aborted = true
			s.wipeToolBuffers()
			return s.syntheticBlockFrame("H1-BUFFER-EXCEEDED", "tool call buffer byte cap exceeded")
		}
		tb.args.WriteString(argsDelta)
		s.totalBytes += len(argsDelta)
	}
	return nil
}

func (s *Session) validateAndEmitAllOpenAI() []byte {
	indices := make([]int, 0, len(s.tools))
	for idx := range s.tools {
		indices = append(indices, idx)
	}
	sort.Ints(indices)

	var out bytes.Buffer
	for _, idx := range indices {
		tb := s.tools[idx]
		dec := s.validateBufferedCall(tb)
		if !dec.Allowed {
			out.Write(s.syntheticBlockFrame(dec.RuleID, dec.Reason))
			continue
		}
		frameObj := map[string]any{
			"choices": []any{
				map[string]any{
					"delta": map[string]any{
						"tool_calls": []any{
							map[string]any{
								"index": tb.index,
								"id":    tb.id,
								"type":  "function",
								"function": map[string]any{
									"name":      tb.name,
									"arguments": tb.args.String(),
								},
							},
						},
					},
					"finish_reason": "tool_calls",
				},
			},
		}
		b, _ := json.Marshal(frameObj)
		out.WriteString("data: " + string(b) + "\n\n")
	}
	s.wipeToolBuffers()
	return out.Bytes()
}

func (s *Session) validateAndEmitAnthropic(tb *toolBuf) []byte {
	dec := s.validateBufferedCall(tb)
	if !dec.Allowed {
		return s.syntheticBlockFrame(dec.RuleID, dec.Reason)
	}
	var out bytes.Buffer
	startObj := map[string]any{
		"type":  "content_block_start",
		"index": tb.index,
		"content_block": map[string]any{
			"type": "tool_use",
			"id":   tb.id,
			"name": tb.name,
		},
	}
	deltaObj := map[string]any{
		"type":  "content_block_delta",
		"index": tb.index,
		"delta": map[string]any{
			"type":         "input_json_delta",
			"partial_json": tb.args.String(),
		},
	}
	stopObj := map[string]any{"type": "content_block_stop", "index": tb.index}
	b1, _ := json.Marshal(startObj)
	b2, _ := json.Marshal(deltaObj)
	b3, _ := json.Marshal(stopObj)
	out.WriteString("event: content_block_start\ndata: " + string(b1) + "\n\n")
	out.WriteString("event: content_block_delta\ndata: " + string(b2) + "\n\n")
	out.WriteString("event: content_block_stop\ndata: " + string(b3) + "\n\n")
	return out.Bytes()
}

func (s *Session) validateBufferedCall(tb *toolBuf) ToolDecision {
	raw := tb.args.Bytes()
	if !json.Valid(raw) {
		return ToolDecision{Allowed: false, RuleID: "H1-MALFORMED-TOOL-JSON", Reason: "assembled tool call arguments are not valid JSON"}
	}
	if s.proc.cfg.ToolValidator == nil {
		return ToolDecision{Allowed: false, RuleID: "H1-NO-VALIDATOR", Reason: "tool validator missing (fail-closed)"}
	}
	return s.proc.cfg.ToolValidator(s.sessionID, tb.name, raw)
}

func (s *Session) flushText(eof bool) []byte {
	if s.textBuf == "" && (!eof || s.exfilSF == nil) {
		return nil
	}

	var ready string
	if eof {
		ready = s.textBuf
		s.textBuf = ""
	} else {
		// Emit immediately up to any trailing incomplete secret/token suffix (protects TTFT while catching split secrets)
		hold := trailingTokenHold(s.textBuf, s.proc.cfg.SlidingWindowChars)
		emitLen := len(s.textBuf) - hold
		if emitLen <= 0 {
			return nil
		}
		ready = s.textBuf[:emitLen]
		s.textBuf = s.textBuf[emitLen:]
	}

	if ready != "" {
		if s.proc.cfg.CanaryRisk != nil {
			if cr := s.proc.cfg.CanaryRisk.CheckOutput(s.sessionID, ready); !cr.Allowed {
				s.aborted = true
				return s.syntheticBlockFrame(cr.RuleID, cr.Reason)
			}
		}
		if s.proc.cfg.SecretFlow != nil {
			sf := s.proc.cfg.SecretFlow.ScanAndRedact(s.sessionID, ready)
			ready = sf.Redacted
		}
		if s.exfilSF != nil {
			ready = s.exfilSF.Feed(ready)
		}
	}
	if eof && s.exfilSF != nil {
		ready += s.exfilSF.Flush()
	}
	if ready == "" {
		return nil
	}
	return s.wrapTextFrame(ready)
}

func (s *Session) wrapTextFrame(text string) []byte {
	if s.provider == ProviderAnthropic {
		obj := map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{"type": "text_delta", "text": text},
		}
		b, _ := json.Marshal(obj)
		return []byte("event: content_block_delta\ndata: " + string(b) + "\n\n")
	}
	obj := map[string]any{
		"choices": []any{
			map[string]any{"delta": map[string]any{"content": text}},
		},
	}
	b, _ := json.Marshal(obj)
	return []byte("data: " + string(b) + "\n\n")
}

func (s *Session) syntheticBlockFrame(ruleID, reason string) []byte {
	msg := fmt.Sprintf("[FIREWALL_BLOCKED: %s — %s]", ruleID, reason)
	if s.provider == ProviderAnthropic {
		obj := map[string]any{
			"type":  "content_block_delta",
			"index": 0,
			"delta": map[string]any{
				"type":    "text_delta",
				"text":    msg,
				"blocked": true,
				"rule_id": ruleID,
			},
		}
		b, _ := json.Marshal(obj)
		return []byte("event: firewall_blocked\ndata: " + string(b) + "\n\n")
	}
	obj := map[string]any{
		"choices": []any{
			map[string]any{
				"delta": map[string]any{
					"content": msg,
				},
				"finish_reason": "content_filter",
			},
		},
		"firewall": map[string]any{
			"blocked": true,
			"rule_id": ruleID,
		},
	}
	b, _ := json.Marshal(obj)
	return []byte("data: " + string(b) + "\n\n")
}

func (s *Session) wipeToolBuffers() {
	clear(s.tools)
	s.totalBytes = 0
}

func trailingTokenHold(s string, maxHold int) int {
	if s == "" {
		return 0
	}
	// If the stream ends on whitespace/punctuation, nothing is split mid-token -> emit immediately (0 TTFT hold!)
	i := len(s)
	for i > 0 && (len(s)-i) < maxHold {
		r := rune(s[i-1])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '+' || r == '/' || r == '=' || r == '%' {
			i--
			continue
		}
		break
	}
	return len(s) - i
}
