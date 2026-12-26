package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/Happycoder0070/cyberprobe/internal/auth"
	"github.com/Happycoder0070/cyberprobe/internal/collector"
	"github.com/Happycoder0070/cyberprobe/internal/detector"
	"github.com/Happycoder0070/cyberprobe/internal/rules"
	"github.com/Happycoder0070/cyberprobe/internal/updater"
)

// Version is overridden via -ldflags "-X main.Version=..." during release builds.
var Version = "0.5.0"

func main() {
	var (
		configPath  = flag.String("config", "configs/agent.yaml", "path to agent YAML configuration file")
		showVersion = flag.Bool("version", false, "print agent version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("cyberprobe-agent %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		return
	}

	cfg, err := loadAgentConfig(*configPath)
	if err != nil {
		log.Fatalf("load agent config failed: %v", err)
	}

	ruleSet, err := rules.Load(cfg.RulesPath)
	if err != nil {
		log.Fatalf("load rules failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	rulesLabel := cfg.RulesPath
	if rulesLabel == "" {
		rulesLabel = "<built-in defaults>"
	}
	log.Printf(
		"cyberprobe-agent %s starting (%s/%s) server=%s token=%s rules=%s collect=%ds heartbeat=%ds detect=%ds",
		Version,
		runtime.GOOS,
		runtime.GOARCH,
		cfg.ServerURL,
		auth.MaskToken(cfg.Token),
		rulesLabel,
		cfg.CollectIntervalSec,
		cfg.HeartbeatIntervalSec,
		cfg.DetectIntervalSec,
	)

	col := collector.New(cfg.DiskPath)
	det := detector.NewEngine(ruleSet)
	upd := updater.New(updater.Options{
		BinaryPath:         cfg.Upgrade.BinaryPath,
		PublicKeyBase64:    cfg.Upgrade.PublicKey,
		ServiceName:        cfg.Upgrade.ServiceName,
		HealthCheckTimeout: cfg.healthCheckTimeout(),
	})
	client := NewClient(cfg, col, det, upd, Version)
	client.Run(ctx)
	log.Printf("cyberprobe-agent stopped")
}
