package main

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// UpgradeConfig configures signed self-upgrade verification and systemd restart behavior.
type UpgradeConfig struct {
	PublicKey            string `yaml:"public_key"`
	ServiceName          string `yaml:"service_name"`
	HealthCheckTimeoutSec int   `yaml:"health_check_timeout_sec"`
	BinaryPath           string `yaml:"binary_path"`
}

// Config defines runtime settings for cyberprobe-agent.
type Config struct {
	ServerURL             string        `yaml:"server_url"`
	Token                 string        `yaml:"token"`
	RulesPath             string        `yaml:"rules_path"`
	CollectIntervalSec    int           `yaml:"collect_interval_sec"`
	HeartbeatIntervalSec  int           `yaml:"heartbeat_interval_sec"`
	DetectIntervalSec     int           `yaml:"detect_interval_sec"`
	DiskPath              string        `yaml:"disk_path"`
	TLSInsecureSkipVerify bool          `yaml:"tls_insecure_skip_verify"`
	Upgrade               UpgradeConfig `yaml:"upgrade"`
}

func defaultAgentConfig() Config {
	return Config{
		CollectIntervalSec:    5,
		HeartbeatIntervalSec:  15,
		DetectIntervalSec:     15,
		DiskPath:              "/",
		TLSInsecureSkipVerify: false,
		Upgrade: UpgradeConfig{
			ServiceName:           "cyberprobe-agent",
			HealthCheckTimeoutSec: 15,
		},
	}
}

func loadAgentConfig(path string) (Config, error) {
	cfg := defaultAgentConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read agent config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse agent config %q: %w", path, err)
	}

	cfg.ServerURL = strings.TrimSpace(cfg.ServerURL)
	cfg.Token = strings.TrimSpace(cfg.Token)
	cfg.RulesPath = strings.TrimSpace(cfg.RulesPath)
	cfg.Upgrade.PublicKey = strings.TrimSpace(cfg.Upgrade.PublicKey)
	cfg.Upgrade.ServiceName = strings.TrimSpace(cfg.Upgrade.ServiceName)
	cfg.Upgrade.BinaryPath = strings.TrimSpace(cfg.Upgrade.BinaryPath)

	u, err := url.Parse(cfg.ServerURL)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
		return Config{}, fmt.Errorf("invalid server_url %q: must use ws:// or wss://", cfg.ServerURL)
	}
	if cfg.Token == "" || cfg.Token == "REPLACE_WITH_NODE_TOKEN" {
		return Config{}, fmt.Errorf("token must be configured with a real node token")
	}

	// Enforce low-resource guardrails suitable for 512MB-1GB VPS nodes.
	if cfg.CollectIntervalSec < 2 {
		cfg.CollectIntervalSec = 5
	}
	if cfg.HeartbeatIntervalSec < 5 {
		cfg.HeartbeatIntervalSec = 15
	}
	if cfg.DetectIntervalSec < 5 {
		cfg.DetectIntervalSec = 15
	}
	if cfg.DiskPath == "" {
		cfg.DiskPath = "/"
	}
	if cfg.Upgrade.ServiceName == "" {
		cfg.Upgrade.ServiceName = "cyberprobe-agent"
	}
	if cfg.Upgrade.HealthCheckTimeoutSec < 3 {
		cfg.Upgrade.HealthCheckTimeoutSec = 15
	}
	return cfg, nil
}

func (c Config) collectInterval() time.Duration {
	return time.Duration(c.CollectIntervalSec) * time.Second
}

func (c Config) heartbeatInterval() time.Duration {
	return time.Duration(c.HeartbeatIntervalSec) * time.Second
}

func (c Config) detectInterval() time.Duration {
	return time.Duration(c.DetectIntervalSec) * time.Second
}

func (c Config) healthCheckTimeout() time.Duration {
	return time.Duration(c.Upgrade.HealthCheckTimeoutSec) * time.Second
}
