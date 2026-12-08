// Command firewall launches the Zero-Trust LLM Security Firewall HTTP/SSE server (Cloud-Run ready).
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nakulcodebase/llmsecurityedge_verse/internal/controlplane/auth"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/demo"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/engine"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/gateway"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/policy"
	"github.com/nakulcodebase/llmsecurityedge_verse/internal/sysguard"
)

func main() {
	if err := sysguard.DisableCoreDumps(); err != nil {
		log.Fatalf("startup failed: %v", err)
	}

	env := strings.ToLower(strings.TrimSpace(os.Getenv("FIREWALL_ENV")))
	if env == "" {
		env = "development"
	}

	allowStub := strings.EqualFold(strings.TrimSpace(os.Getenv("FIREWALL_ALLOW_STUB_STEPUP")), "true")
	stepUp := auth.NewStepUpVerifier(auth.StepUpConfig{
		Env:           env,
		AllowStub:     allowStub,
		DevPassphrase: os.Getenv("FIREWALL_STEPUP_DEV_PASSPHRASE"),
	})
	if err := stepUp.ValidateStartup(); err != nil {
		log.Fatalf("startup refused: %v", err)
	}

	keys, err := sysguard.LoadRuntimeKeys()
	if err != nil {
		if env == "production" {
			log.Fatalf("production startup requires valid runtime keys: %v", err)
		}
		// Ephemeral random RAM keys for local non-production quickstart if .env not sourced
		keys = generateEphemeralDevKeys()
	}

	polPath := os.Getenv("FIREWALL_POLICY_PATH")
	if polPath == "" {
		polPath = "policy/default.yaml"
	}
	pol, err := policy.LoadFile(polPath)
	if err != nil {
		log.Fatalf("failed loading policy %s: %v", polPath, err)
	}

	eng, err := engine.New(pol, engine.Deps{
		HMACKey:      keys.HITLHMACKey,
		AuditPrivKey: keys.AuditSignPriv,
		Resolver:     demo.MockResolver{},
		PinnedTools:  engine.DefaultDemoTools(),
		Clock:        time.Now,
	})
	if err != nil {
		log.Fatalf("failed initializing firewall engine: %v", err)
	}

	srv, err := gateway.NewServer(eng, gateway.Config{
		Env:            env,
		AllowedOrigin:  os.Getenv("FIREWALL_ALLOWED_ORIGIN"),
		PolicySignPriv: keys.PolicySignPriv,
		PolicySignPub:  keys.PolicySignPub,
		StepUpVerifier: stepUp,
	})
	if err != nil {
		log.Fatalf("failed initializing gateway: %v", err)
	}

	addr := os.Getenv("FIREWALL_ADDR")
	if port := strings.TrimSpace(os.Getenv("PORT")); port != "" {
		// Google Cloud Run injects PORT and requires binding 0.0.0.0:$PORT
		addr = "0.0.0.0:" + port
	}
	if addr == "" {
		addr = "127.0.0.1:8080"
	}

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("llmsecurityedge_verse listening on %s (env=%s, zdr=true, stub_stepup=%v)", addr, env, stepUp.StubEnabled())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

func generateEphemeralDevKeys() *sysguard.RuntimeKeys {
	gen := func() string {
		var b [32]byte
		_, _ = rand.Read(b[:])
		return hex.EncodeToString(b[:])
	}
	_ = os.Setenv("FIREWALL_HITL_HMAC_KEY", gen())
	_ = os.Setenv("FIREWALL_SESSION_MAC_KEY", gen())
	_ = os.Setenv("FIREWALL_POLICY_SIGNING_SEED", gen())
	_ = os.Setenv("FIREWALL_AUDIT_SIGNING_SEED", gen())
	k, _ := sysguard.LoadRuntimeKeys()
	return k
}
