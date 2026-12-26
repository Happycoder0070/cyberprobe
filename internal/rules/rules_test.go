package rules

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadYAMLAndJSONRules(t *testing.T) {
	dir := t.TempDir()

	yamlPath := filepath.Join(dir, "rules.yaml")
	yamlContent := `
version: 1
whitelist:
  ips:
    - "192.0.2.10"
    - "198.51.100.0/24"
  users:
    - "ops-demo"
  process_names:
    - "sshd"
  process_paths:
    - "/usr/local/bin/trusted-daemon"
  services:
    - "ssh.service"
  ssh_key_fingerprints:
    - "SHA256:TrustedDemoFingerprint"
detectors:
  auth_log:
    enabled: true
    max_lines_per_tick: 99999
    brute_force_threshold: 4
  process:
    enabled: true
    suspicious_name_patterns:
      - "demo-miner"
    suspicious_path_prefixes:
      - "/tmp/"
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	rs, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load YAML failed: %v", err)
	}
	if rs.Detectors.AuthLog.MaxLinesPerTick != 2000 {
		t.Fatalf("expected max_lines_per_tick capped at 2000, got %d", rs.Detectors.AuthLog.MaxLinesPerTick)
	}
	if !rs.IsWhitelistedIP("192.0.2.10") || !rs.IsWhitelistedIP("198.51.100.42") || rs.IsWhitelistedIP("203.0.113.9") {
		t.Fatal("IP/CIDR whitelist matching mismatch")
	}
	if !rs.IsWhitelistedSSHKey("SHA256:TrustedDemoFingerprint") {
		t.Fatal("SSH key fingerprint whitelist failed")
	}
	if rule, ok := rs.MatchSuspiciousProcess("demo-miner-v1", "/usr/bin/foo", ""); !ok || rule != "pattern:demo-miner" {
		t.Fatalf("expected suspicious pattern match, got ok=%v rule=%q", ok, rule)
	}
	if rule, ok := rs.MatchSuspiciousProcess("payload", "/tmp/payload", ""); !ok || rule != "path_prefix:/tmp/" {
		t.Fatalf("expected suspicious path prefix match, got ok=%v rule=%q", ok, rule)
	}
	if _, ok := rs.MatchSuspiciousProcess("sshd", "/tmp/sshd", ""); ok {
		t.Fatal("whitelisted process name must not trigger suspicious match")
	}

	// Verify JSON rules loading as well.
	jsonPath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(jsonPath, []byte(`{"version":1,"whitelist":{"ips":["203.0.113.5"]}}`), 0o600); err != nil {
		t.Fatalf("write json: %v", err)
	}
	rsJSON, err := Load(jsonPath)
	if err != nil {
		t.Fatalf("Load JSON failed: %v", err)
	}
	if !rsJSON.IsWhitelistedIP("203.0.113.5") {
		t.Fatal("expected JSON whitelisted IP to match")
	}
}
