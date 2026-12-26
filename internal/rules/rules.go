package rules

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// RuleSet defines externally loaded intrusion detection rules and whitelists.
// Real private signatures, IPs, and paths must live outside public source code.
type RuleSet struct {
	Version   int             `yaml:"version" json:"version"`
	Whitelist WhitelistConfig `yaml:"whitelist" json:"whitelist"`
	Detectors DetectorsConfig `yaml:"detectors" json:"detectors"`

	// Pre-parsed lookup structures populated by compile().
	exactIPs   map[netip.Addr]struct{}
	ipPrefixes []netip.Prefix
	users      map[string]struct{}
	procNames  map[string]struct{}
	procPaths  map[string]struct{}
	services   map[string]struct{}
	sshKeyFPs  map[string]struct{}
}

type WhitelistConfig struct {
	IPs                []string `yaml:"ips" json:"ips"`
	Users              []string `yaml:"users" json:"users"`
	ProcessNames       []string `yaml:"process_names" json:"process_names"`
	ProcessPaths       []string `yaml:"process_paths" json:"process_paths"`
	Services           []string `yaml:"services" json:"services"`
	SSHKeyFingerprints []string `yaml:"ssh_key_fingerprints" json:"ssh_key_fingerprints"`
}

type DetectorsConfig struct {
	SSHKey  SSHKeyDetectorConfig  `yaml:"ssh_key" json:"ssh_key"`
	AuthLog AuthLogDetectorConfig `yaml:"auth_log" json:"auth_log"`
	Process ProcessDetectorConfig `yaml:"process" json:"process"`
	Service ServiceDetectorConfig `yaml:"service" json:"service"`
}

type SSHKeyDetectorConfig struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	WatchPaths []string `yaml:"watch_paths" json:"watch_paths"`
	Severity   string   `yaml:"severity" json:"severity"`
}

type AuthLogDetectorConfig struct {
	Enabled                 bool   `yaml:"enabled" json:"enabled"`
	LogPath                 string `yaml:"log_path" json:"log_path"`
	UseJournaldFallback     bool   `yaml:"use_journald_fallback" json:"use_journald_fallback"`
	MaxLinesPerTick         int    `yaml:"max_lines_per_tick" json:"max_lines_per_tick"`
	AlertOnRootLogin        bool   `yaml:"alert_on_root_login" json:"alert_on_root_login"`
	AlertOnNonWhitelistedIP bool   `yaml:"alert_on_non_whitelisted_ip" json:"alert_on_non_whitelisted_ip"`
	BruteForceThreshold     int    `yaml:"brute_force_threshold" json:"brute_force_threshold"`
	BruteForceWindowSec     int    `yaml:"brute_force_window_sec" json:"brute_force_window_sec"`
}

type ProcessDetectorConfig struct {
	Enabled                bool     `yaml:"enabled" json:"enabled"`
	SuspiciousNamePatterns []string `yaml:"suspicious_name_patterns" json:"suspicious_name_patterns"`
	SuspiciousPathPrefixes []string `yaml:"suspicious_path_prefixes" json:"suspicious_path_prefixes"`
	AlertOnNewBaselineDiff bool     `yaml:"alert_on_new_baseline_diff" json:"alert_on_new_baseline_diff"`
}

type ServiceDetectorConfig struct {
	Enabled           bool     `yaml:"enabled" json:"enabled"`
	UnitDirs          []string `yaml:"unit_dirs" json:"unit_dirs"`
	AlertOnNewService bool     `yaml:"alert_on_new_service" json:"alert_on_new_service"`
}

// Default returns a minimal, safe, generic rule set containing zero private data.
func Default() *RuleSet {
	rs := &RuleSet{
		Version: 1,
		Detectors: DetectorsConfig{
			SSHKey: SSHKeyDetectorConfig{
				Enabled: true,
				WatchPaths: []string{
					"/root/.ssh/authorized_keys",
					"/home/*/.ssh/authorized_keys",
				},
				Severity: "high",
			},
			AuthLog: AuthLogDetectorConfig{
				Enabled:                 true,
				LogPath:                 "/var/log/auth.log",
				UseJournaldFallback:     true,
				MaxLinesPerTick:         400,
				AlertOnRootLogin:        true,
				AlertOnNonWhitelistedIP: true,
				BruteForceThreshold:     5,
				BruteForceWindowSec:     300,
			},
			Process: ProcessDetectorConfig{
				Enabled:                true,
				SuspiciousNamePatterns: []string{},
				SuspiciousPathPrefixes: []string{"/tmp/", "/dev/shm/"},
				AlertOnNewBaselineDiff: false,
			},
			Service: ServiceDetectorConfig{
				Enabled: true,
				UnitDirs: []string{
					"/etc/systemd/system",
				},
				AlertOnNewService: true,
			},
		},
	}
	_ = rs.compile()
	return rs
}

// Load reads an external YAML or JSON rules file and merges safe defaults.
// When path is empty, Default() is returned.
func Load(path string) (*RuleSet, error) {
	rs := Default()
	if strings.TrimSpace(path) == "" {
		return rs, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rules file %q: %w", path, err)
	}

	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json":
		if err := json.Unmarshal(raw, rs); err != nil {
			return nil, fmt.Errorf("parse json rules %q: %w", path, err)
		}
	default:
		if err := yaml.Unmarshal(raw, rs); err != nil {
			return nil, fmt.Errorf("parse yaml rules %q: %w", path, err)
		}
	}

	if err := rs.compile(); err != nil {
		return nil, fmt.Errorf("validate rules %q: %w", path, err)
	}
	return rs, nil
}

func (r *RuleSet) compile() error {
	// Enforce low-memory bounds for 512MB-1GB Debian VPS nodes.
	if r.Detectors.AuthLog.MaxLinesPerTick <= 0 {
		r.Detectors.AuthLog.MaxLinesPerTick = 400
	}
	if r.Detectors.AuthLog.MaxLinesPerTick > 2000 {
		r.Detectors.AuthLog.MaxLinesPerTick = 2000
	}
	if r.Detectors.AuthLog.BruteForceThreshold <= 0 {
		r.Detectors.AuthLog.BruteForceThreshold = 5
	}
	if r.Detectors.AuthLog.BruteForceWindowSec <= 0 {
		r.Detectors.AuthLog.BruteForceWindowSec = 300
	}
	if strings.TrimSpace(r.Detectors.SSHKey.Severity) == "" {
		r.Detectors.SSHKey.Severity = "high"
	}

	r.exactIPs = make(map[netip.Addr]struct{}, len(r.Whitelist.IPs))
	r.ipPrefixes = r.ipPrefixes[:0]
	for _, entry := range r.Whitelist.IPs {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			pfx, err := netip.ParsePrefix(entry)
			if err != nil {
				return fmt.Errorf("invalid whitelist CIDR %q: %w", entry, err)
			}
			r.ipPrefixes = append(r.ipPrefixes, pfx)
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return fmt.Errorf("invalid whitelist IP %q: %w", entry, err)
			}
			r.exactIPs[addr.Unmap()] = struct{}{}
		}
	}

	r.users = toSet(r.Whitelist.Users, false)
	r.procNames = toSet(r.Whitelist.ProcessNames, true)
	r.procPaths = toSet(r.Whitelist.ProcessPaths, false)
	r.services = toSet(r.Whitelist.Services, false)
	r.sshKeyFPs = toSet(r.Whitelist.SSHKeyFingerprints, false)
	return nil
}

func toSet(items []string, lower bool) map[string]struct{} {
	m := make(map[string]struct{}, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if lower {
			s = strings.ToLower(s)
		}
		m[s] = struct{}{}
	}
	return m
}

func (r *RuleSet) IsWhitelistedIP(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if _, ok := r.exactIPs[addr]; ok {
		return true
	}
	for _, pfx := range r.ipPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func (r *RuleSet) IsWhitelistedUser(user string) bool {
	_, ok := r.users[strings.TrimSpace(user)]
	return ok
}

func (r *RuleSet) IsWhitelistedProcess(name, exePath string) bool {
	if _, ok := r.procNames[strings.ToLower(strings.TrimSpace(name))]; ok {
		return true
	}
	if exePath != "" {
		if _, ok := r.procPaths[strings.TrimSpace(exePath)]; ok {
			return true
		}
	}
	return false
}

func (r *RuleSet) IsWhitelistedService(serviceName string) bool {
	_, ok := r.services[strings.TrimSpace(serviceName)]
	return ok
}

func (r *RuleSet) IsWhitelistedSSHKey(fingerprint string) bool {
	_, ok := r.sshKeyFPs[strings.TrimSpace(fingerprint)]
	return ok
}

// MatchSuspiciousProcess checks a process name, executable path, and command line
// against externally configured suspicious patterns and path prefixes.
func (r *RuleSet) MatchSuspiciousProcess(name, exePath, cmdline string) (string, bool) {
	if r.IsWhitelistedProcess(name, exePath) {
		return "", false
	}
	lowerName := strings.ToLower(name)
	lowerCmd := strings.ToLower(cmdline)
	for _, pat := range r.Detectors.Process.SuspiciousNamePatterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if strings.Contains(lowerName, p) || strings.Contains(lowerCmd, p) {
			return "pattern:" + p, true
		}
	}
	for _, pfx := range r.Detectors.Process.SuspiciousPathPrefixes {
		p := strings.TrimSpace(pfx)
		if p == "" {
			continue
		}
		if strings.HasPrefix(exePath, p) {
			return "path_prefix:" + p, true
		}
	}
	return "", false
}
