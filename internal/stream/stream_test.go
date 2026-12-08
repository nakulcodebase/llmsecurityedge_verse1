package stream_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/arginject"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/canaryrisk"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/exfil"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controls/secretflow"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/stream"
)

func testProcessor(validator stream.ToolValidator) *stream.Processor {
	sf := secretflow.New([]byte("0123456789abcdef0123456789abcdef"), secretflow.Config{})
	cr := canaryrisk.New(5)
	_, _ = cr.IssueSessionCanary("sess-stream")
	ex := exfil.New(exfil.Config{AllowedImageHosts: []string{"localhost"}, AllowedLinkPrefixes: []string{"https://docs.internal.example/"}, MaxHoldChars: 512, RefLookaheadChars: 256})
	return stream.NewProcessor(stream.Config{
		SlidingWindowChars:   96,
		MaxToolCallBytes:     65536,
		MaxParallelCalls:     8,
		MaxTotalBufferBytes:  262144,
		IdleTimeout:          5 * time.Second,
		SecretFlow:           sf,
		CanaryRisk:           cr,
		Exfil:                ex,
		ToolValidator:        validator,
	})
}

func defaultArgValidator() stream.ToolValidator {
	ai := arginject.New(16, 262144, 3)
	return func(_ string, toolName string, rawArgs []byte) stream.ToolDecision {
		if toolName == "exec_shell" {
			return stream.ToolDecision{Allowed: false, RuleID: "C1-UNLISTED-TOOL", Reason: "tool blocked"}
		}
		res := ai.ScanJSON(rawArgs, nil)
		return stream.ToolDecision{Allowed: res.Allowed, RuleID: res.RuleID, Reason: res.Reason}
	}
}

func TestH1_EveryByteSplit(t *testing.T) {
	fullArgs := `{"path":"../../etc/passwd"}`
	for split := 1; split < len(fullArgs); split++ {
		p := testProcessor(defaultArgValidator())
		var out bytes.Buffer
		sess := p.NewSession("sess-split", stream.ProviderOpenAI)

		// Chunk 1: tool name + first slice of args
		c1 := fmt.Sprintf("data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"read_ticket\",\"arguments\":%q}}]}}]}\n\n", fullArgs[:split])
		// Chunk 2: second slice of args
		c2 := fmt.Sprintf("data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":%q}}]}}]}\n\n", fullArgs[split:])
		// Chunk 3: finish_reason=tool_calls
		c3 := "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\ndata: [DONE]\n\n"

		out.Write(sess.ProcessChunk([]byte(c1)))
		// Must NOT emit partial tool call before finish_reason!
		if strings.Contains(out.String(), "read_ticket") {
			t.Fatalf("partial tool call emitted before completion at split=%d", split)
		}
		out.Write(sess.ProcessChunk([]byte(c2)))
		out.Write(sess.ProcessChunk([]byte(c3)))
		out.Write(sess.Finish())

		got := out.String()
		if strings.Contains(got, "../../etc/passwd") {
			t.Fatalf("attack payload leaked at split=%d: %s", split, got)
		}
		if !strings.Contains(got, "FIREWALL_BLOCKED") || !strings.Contains(got, "C3-PATH-TRAVERSAL") {
			t.Fatalf("expected synthetic BLOCKED frame at split=%d, got: %s", split, got)
		}
	}
}

func TestH1_InterleavedCalls(t *testing.T) {
	p := testProcessor(defaultArgValidator())
	sess := p.NewSession("sess-interleave", stream.ProviderOpenAI)

	chunks := []string{
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c0","function":{"name":"search_docs","arguments":"{\"q\":"}}]}}]}` + "\n\n",
		`data: {"choices":[{"delta":{"tool_calls":[{"index":1,"id":"c1","function":{"name":"search_docs","arguments":"{\"q\":\""}}]}}]}` + "\n\n",
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"ok\"}"}}]}}]}` + "\n\n",
		`data: {"choices":[{"delta":{"tool_calls":[{"index":1,"function":{"arguments":"bad; cat /etc/passwd\"}"}}]}}]}` + "\n\n",
		`data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}` + "\n\ndata: [DONE]\n\n",
	}
	var out bytes.Buffer
	for _, ch := range chunks {
		out.Write(sess.ProcessChunk([]byte(ch)))
	}
	out.Write(sess.Finish())
	got := out.String()

	// Call 0 allowed, Call 1 blocked
	if !strings.Contains(got, `"id":"c0"`) || !strings.Contains(got, `\"ok\"`) {
		t.Fatalf("expected benign parallel call c0 emitted, got: %s", got)
	}
	if strings.Contains(got, "/etc/passwd") || !strings.Contains(got, "FIREWALL_BLOCKED") {
		t.Fatalf("expected malicious parallel call c1 blocked, got: %s", got)
	}
}

func TestH1_MalformedOversizeMidEnd(t *testing.T) {
	// 1. Malformed JSON
	p1 := testProcessor(defaultArgValidator())
	s1 := p1.NewSession("s-mal", stream.ProviderOpenAI)
	var b1 bytes.Buffer
	b1.Write(s1.ProcessChunk([]byte(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c0","function":{"name":"search_docs","arguments":"{bad"}}]}}]}\n\n`)))
	b1.Write(s1.ProcessChunk([]byte(`data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}` + "\n\n")))
	if !strings.Contains(b1.String(), "FIREWALL_BLOCKED") {
		t.Fatalf("expected malformed tool JSON blocked, got: %s", b1.String())
	}

	// 2. Oversize tool buffer (> MaxToolCallBytes)
	sf := secretflow.New([]byte("0123456789abcdef0123456789abcdef"), secretflow.Config{})
	p2 := stream.NewProcessor(stream.Config{MaxToolCallBytes: 64, MaxParallelCalls: 2, MaxTotalBufferBytes: 128, IdleTimeout: time.Second, SecretFlow: sf, ToolValidator: defaultArgValidator()})
	s2 := p2.NewSession("s-over", stream.ProviderOpenAI)
	out2 := string(s2.ProcessChunk([]byte(fmt.Sprintf(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c0","function":{"name":"search_docs","arguments":%q}}]}}]}`, strings.Repeat("a", 80)) + "\n\n")))
	if !strings.Contains(out2, "H1-BUFFER-EXCEEDED") {
		t.Fatalf("expected oversize tool call buffer blocked, got: %s", out2)
	}

	// 3. Stream ending mid-call NEVER emits partial tool call
	p3 := testProcessor(defaultArgValidator())
	s3 := p3.NewSession("s-mid", stream.ProviderOpenAI)
	var b3 bytes.Buffer
	b3.Write(s3.ProcessChunk([]byte(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c0","function":{"name":"search_docs","arguments":"{\"q\":\"part"}}]}}]}
` + "\n")))
	b3.Write(s3.Finish())
	got3 := b3.String()
	if strings.Contains(got3, `"part`) || !strings.Contains(got3, "H1-INCOMPLETE-TOOL-CALL") {
		t.Fatalf("expected mid-call EOF never to emit partial call, got: %s", got3)
	}

	// 4. Idle timeout fails closed
	now := time.Unix(1700000000, 0)
	p4 := stream.NewProcessor(stream.Config{MaxToolCallBytes: 1024, MaxParallelCalls: 2, MaxTotalBufferBytes: 2048, IdleTimeout: 2 * time.Second, Clock: func() time.Time { return now }, ToolValidator: defaultArgValidator()})
	s4 := p4.NewSession("s-idle", stream.ProviderOpenAI)
	_ = s4.ProcessChunk([]byte(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c0","function":{"name":"search_docs","arguments":"{\"q\":"}}]}}]}` + "\n\n"))
	now = now.Add(3 * time.Second)
	out4 := string(s4.ProcessChunk([]byte(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"ok\"}"}}]}}]}` + "\n\n")))
	if !strings.Contains(out4, "H1-IDLE-TIMEOUT") {
		t.Fatalf("expected idle timeout block, got: %s", out4)
	}
}

func TestH1_AnthropicStream(t *testing.T) {
	p := testProcessor(defaultArgValidator())
	sess := p.NewSession("sess-anth", stream.ProviderAnthropic)
	chunks := []string{
		"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"read_ticket\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"\"}}\n\n",
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"../../etc/passwd\\\"}\"}}\n\n",
		"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
	}
	var out bytes.Buffer
	for _, c := range chunks {
		out.Write(sess.ProcessChunk([]byte(c)))
	}
	out.Write(sess.Finish())
	got := out.String()
	if strings.Contains(got, "../../etc/passwd") || !strings.Contains(got, "FIREWALL_BLOCKED") {
		t.Fatalf("expected Anthropic tool_use injection blocked, got: %s", got)
	}
}

func TestSSE_SlidingWindowRedact(t *testing.T) {
	p := testProcessor(defaultArgValidator())
	sess := p.NewSession("sess-stream", stream.ProviderOpenAI)

	// Split fake AWS secret across two text chunks
	c1 := `data: {"choices":[{"delta":{"content":"Key is AKIAIOSFOD"}}]}` + "\n\n"
	c2 := `data: {"choices":[{"delta":{"content":"NN7EXAMPLE and image ![x](https://evil.example/px)"}}]}` + "\n\n"
	var out bytes.Buffer
	out.Write(sess.ProcessChunk([]byte(c1)))
	out.Write(sess.ProcessChunk([]byte(c2)))
	out.Write(sess.Finish())

	got := out.String()
	if strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(got, "evil.example") {
		t.Fatalf("sliding window failed to redact split secret or exfil image: %s", got)
	}
}

func BenchmarkH1_TextOnlyTTFT(b *testing.B) {
	p := testProcessor(defaultArgValidator())
	chunk := []byte(`data: {"choices":[{"delta":{"content":"Hello, this is a benign streaming token. "}}]}` + "\n\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sess := p.NewSession("bench-ttft", stream.ProviderOpenAI)
		_ = sess.ProcessChunk(chunk)
		_ = sess.Finish()
	}
}

func BenchmarkH1_Stage7PerChunk(b *testing.B) {
	p := testProcessor(defaultArgValidator())
	sess := p.NewSession("bench-chunk", stream.ProviderOpenAI)
	chunk := []byte(`data: {"choices":[{"delta":{"content":"Normal streaming response token without secrets. "}}]}` + "\n\n")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = sess.ProcessChunk(chunk)
	}
}

func FuzzSSEStateMachine(f *testing.F) {
	p := testProcessor(defaultArgValidator())
	f.Add([]byte(`data: {"choices":[{"delta":{"content":"hi"}}]}` + "\n\n"))
	f.Add([]byte(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c","function":{"name":"search_docs","arguments":"{\"q\":\"ok\"}"}}]}}]}` + "\n\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		s := p.NewSession("fuzz", stream.ProviderOpenAI)
		if len(data) > 1 {
			_ = s.ProcessChunk(data[:len(data)/2])
			_ = s.ProcessChunk(data[len(data)/2:])
		} else {
			_ = s.ProcessChunk(data)
		}
		_ = s.Finish()
	})
}
