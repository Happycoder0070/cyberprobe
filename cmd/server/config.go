package main

import (
	"fmt"
	"os"
	"strings"
	"time"
	_ "time/tzdata"

	"gopkg.in/yaml.v3"

	"github.com/Happycoder0070/cyberprobe/internal/notify"
)

const (
	placeholderAdminPassword = "REPLACE_WITH_ADMIN_PASSWORD"
	placeholderBotToken      = "REPLACE_WITH_BOT_TOKEN"
	placeholderChatID        = "REPLACE_WITH_CHAT_ID"
)

// AdminConfig controls web control-plane authentication.
type AdminConfig struct {
	Username        string `yaml:"username"`
	PasswordHash    string `yaml:"password_hash"`
	Password        string `yaml:"password"`
	SessionTTLHours int    `yaml:"session_ttl_hours"`
}

// Config defines runtime settings for cyberprobe-server.
type Config struct {
	ListenAddr          string                `yaml:"listen_addr"`
	PublicWSURL         string                `yaml:"public_ws_url"`
	DBPath              string                `yaml:"db_path"`
	HeartbeatTimeoutSec int                   `yaml:"heartbeat_timeout_sec"`
	RawRetentionDays    int                   `yaml:"raw_retention_days"`
	HourlyRetentionDays int                   `yaml:"hourly_retention_days"`
	CleanupIntervalMin  int                   `yaml:"cleanup_interval_min"`
	EventDedupSec       int                   `yaml:"event_dedup_sec"`
	TrafficTimezone     string                `yaml:"traffic_timezone"`
	Admin               AdminConfig           `yaml:"admin"`
	Telegram            notify.TelegramConfig `yaml:"telegram"`
}

func defaultConfig() Config {
	return Config{
		ListenAddr:          "127.0.0.1:8080",
		PublicWSURL:         "wss://probe.example.com/ws/agent",
		DBPath:              "./data/cyberprobe.db",
		HeartbeatTimeoutSec: 45,
		RawRetentionDays:    7,
		HourlyRetentionDays: 90,
		CleanupIntervalMin:  60,
		EventDedupSec:       300,
		TrafficTimezone:     "UTC",
		Admin: AdminConfig{
			Username:        "admin",
			SessionTTLHours: 24,
		},
		Telegram: notify.TelegramConfig{
			Enabled:     false,
			APIBaseURL:  "https://api.telegram.org",
			MinSeverity: "warn",
			CooldownSec: 300,
		},
	}
}

func loadConfig(path string) (Config, error) {
	cfg := defaultConfig()
	if path == "" {
		return cfg, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read server config %q: %w", path, err)
	}
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse server config %q: %w", path, err)
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:8080"
	}
	if strings.TrimSpace(cfg.PublicWSURL) == "" {
		cfg.PublicWSURL = "wss://probe.example.com/ws/agent"
	}
	if cfg.DBPath == "" {
		cfg.DBPath = "./data/cyberprobe.db"
	}
	if cfg.HeartbeatTimeoutSec < 10 {
		cfg.HeartbeatTimeoutSec = 45
	}
	if cfg.RawRetentionDays < 1 {
		cfg.RawRetentionDays = 7
	}
	if cfg.HourlyRetentionDays < 1 {
		cfg.HourlyRetentionDays = 90
	}
	if cfg.CleanupIntervalMin < 5 {
		cfg.CleanupIntervalMin = 60
	}
	if strings.TrimSpace(cfg.Admin.Username) == "" {
		cfg.Admin.Username = "admin"
	}
	if cfg.Admin.SessionTTLHours < 1 {
		cfg.Admin.SessionTTLHours = 24
	}
	if strings.TrimSpace(cfg.Admin.Password) == placeholderAdminPassword ||
		strings.TrimSpace(cfg.Admin.PasswordHash) == placeholderAdminPassword {
		return Config{}, fmt.Errorf("admin password is still set to placeholder %q; configure a real password_hash or password", placeholderAdminPassword)
	}
	if cfg.EventDedupSec < 0 {
		cfg.EventDedupSec = 300
	}
	cfg.TrafficTimezone = strings.TrimSpace(cfg.TrafficTimezone)
	if cfg.TrafficTimezone == "" {
		cfg.TrafficTimezone = "UTC"
	}
	if _, err := cfg.TrafficLocation(); err != nil {
		return Config{}, err
	}
	if cfg.Telegram.Enabled {
		bt := strings.TrimSpace(cfg.Telegram.BotToken)
		cid := strings.TrimSpace(cfg.Telegram.ChatID)
		if bt == "" || bt == placeholderBotToken {
			return Config{}, fmt.Errorf("telegram.bot_token must be set to a real bot token when telegram.enabled is true")
		}
		if cid == "" || cid == placeholderChatID {
			return Config{}, fmt.Errorf("telegram.chat_id must be set to a real chat id when telegram.enabled is true")
		}
		if cfg.Telegram.CooldownSec <= 0 {
			cfg.Telegram.CooldownSec = 300
		}
		if strings.TrimSpace(cfg.Telegram.MinSeverity) == "" {
			cfg.Telegram.MinSeverity = "warn"
		}
	}
	return cfg, nil
}

func (c Config) heartbeatTimeout() time.Duration {
	return time.Duration(c.HeartbeatTimeoutSec) * time.Second
}

func (c Config) cleanupInterval() time.Duration {
	return time.Duration(c.CleanupIntervalMin) * time.Minute
}

func (c Config) sessionTTL() time.Duration {
	return time.Duration(c.Admin.SessionTTLHours) * time.Hour
}

// TrafficLocation parses TrafficTimezone (defaulting to UTC) into a *time.Location.
func (c Config) TrafficLocation() (*time.Location, error) {
	tz := strings.TrimSpace(c.TrafficTimezone)
	if tz == "" || strings.EqualFold(tz, "UTC") {
		return time.UTC, nil
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("invalid traffic_timezone %q: %w", tz, err)
	}
	return loc, nil
}
