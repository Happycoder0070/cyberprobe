package detector

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Happycoder0070/cyberprobe/internal/rules"
)

// generateSyntheticOpenSSHKey creates a throwaway in-memory ssh-ed25519 public key line for tests.
func generateSyntheticOpenSSHKey(t *testing.T, comment string) (line string, rawBlobB64 string, expectedFP string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	const keyType = "ssh-ed25519"
	var blob []byte
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(keyType)))
	blob = append(blob, lenBuf[:]...)
	blob = append(blob, keyType...)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(pub)))
	blob = append(blob, lenBuf[:]...)
	blob = append(blob, pub...)

	rawBlobB64 = base64.StdEncoding.EncodeToString(blob)
	sum := sha256.Sum256(blob)
	expectedFP = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	line = keyType + " " + rawBlobB64 + " " + comment
	return line, rawBlobB64, expectedFP
}

func TestSSHKeyWatcherBaselineAndSanitizedDiff(t *testing.T) {
	dir := t.TempDir()
	akPath := filepath.Join(dir, "authorized_keys")

	existingLine, _, existingFP := generateSyntheticOpenSSHKey(t, "baseline@demo")
	addedLine, addedBlob, addedFP := generateSyntheticOpenSSHKey(t, "intruder@demo")
	trustedLine, _, trustedFP := generateSyntheticOpenSSHKey(t, "trusted@demo")

	if err := os.WriteFile(akPath, []byte(existingLine+"\n"), 0o600); err != nil {
		t.Fatalf("write authorized_keys: %v", err)
	}

	rs := rules.Default()
	rs.Detectors.SSHKey.WatchPaths = []string{akPath}
	rs.Whitelist.SSHKeyFingerprints = []string{trustedFP}
	rs, err := compileTestRules(rs, dir)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}

	watcher := NewSSHKeyWatcher(rs)
	sync := watcher.InitBaseline()
	if len(sync.Items) != 1 || sync.Items[0].Fingerprint != existingFP {
		t.Fatalf("unexpected baseline items: %+v", sync.Items)
	}
	// Verify raw blob is absent from baseline payload.
	if strings.Contains(sync.Items[0].PayloadJSON, addedBlob) {
		t.Fatal("raw key blob leaked into baseline payload")
	}

	// Append one untrusted key and one whitelisted key.
	content := existingLine + "\nfrom=\"192.0.2.1\" " + addedLine + "\n" + trustedLine + "\n"
	if err := os.WriteFile(akPath, []byte(content), 0o600); err != nil {
		t.Fatalf("append authorized_keys: %v", err)
	}

	events := watcher.Scan()
	if len(events) != 1 {
		t.Fatalf("expected exactly 1 ssh_key_added event (trusted key suppressed), got %d: %+v", len(events), events)
	}
	ev := events[0]
	if ev.Kind != "ssh_key_added" || ev.Fingerprint != addedFP || ev.Severity != "high" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if strings.Contains(ev.Summary, addedBlob) || strings.Contains(ev.RawJSON, addedBlob) {
		t.Fatal("raw SSH public key blob MUST NOT appear in summary or raw_json")
	}

	// Remove the added key and verify ssh_key_removed alert.
	if err := os.WriteFile(akPath, []byte(existingLine+"\n"+trustedLine+"\n"), 0o600); err != nil {
		t.Fatalf("rewrite authorized_keys: %v", err)
	}
	events = watcher.Scan()
	if len(events) != 1 || events[0].Kind != "ssh_key_removed" || events[0].Fingerprint != addedFP {
		t.Fatalf("expected ssh_key_removed event for %s, got %+v", addedFP, events)
	}
}

func TestAuthLogWatcherCursorRotationAndBruteForce(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")

	// Pre-existing historical line must be ignored after Seed().
	old := "Dec 26 10:00:00 host sshd[100]: Accepted publickey for root from 203.0.113.10 port 50000 ssh2\n"
	if err := os.WriteFile(logPath, []byte(old), 0o600); err != nil {
		t.Fatalf("write initial auth.log: %v", err)
	}

	rs := rules.Default()
	rs.Detectors.AuthLog.LogPath = logPath
	rs.Detectors.AuthLog.UseJournaldFallback = false
	rs.Detectors.AuthLog.BruteForceThreshold = 5
	rs.Whitelist.IPs = []string{"192.0.2.10"}
	rs, err := compileTestRules(rs, dir)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}

	ctx := context.Background()
	w := NewAuthLogWatcher(rs)
	w.Seed(ctx)

	if evs := w.Scan(ctx); len(evs) != 0 {
		t.Fatalf("expected 0 events right after seed, got %+v", evs)
	}

	// Append whitelisted login (must be suppressed), untrusted root login, and 5 failed attempts.
	var sb strings.Builder
	sb.WriteString("Dec 26 10:01:00 host sshd[101]: Accepted publickey for root from 192.0.2.10 port 50001 ssh2\n")
	sb.WriteString("Dec 26 10:01:02 host sshd[102]: Accepted publickey for root from 203.0.113.77 port 50002 ssh2\n")
	for i := 0; i < 5; i++ {
		sb.WriteString("Dec 26 10:01:10 host sshd[103]: Failed password for invalid user admin from 198.51.100.88 port 50010 ssh2\n")
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open auth.log append: %v", err)
	}
	_, _ = f.WriteString(sb.String())
	_ = f.Close()

	events := w.Scan(ctx)
	if len(events) != 2 {
		t.Fatalf("expected 2 events (root_login + ssh_brute_force), got %d: %+v", len(events), events)
	}
	if events[0].Kind != "root_login" || events[0].Severity != "critical" || events[0].Fingerprint != "root_login:203.0.113.77" {
		t.Fatalf("unexpected first event: %+v", events[0])
	}
	if events[1].Kind != "ssh_brute_force" || events[1].Severity != "high" || events[1].Fingerprint != "ssh_brute:198.51.100.88" {
		t.Fatalf("unexpected second event: %+v", events[1])
	}

	// Simulate log rotation / truncation and verify reading resumes from offset 0.
	rotated := "Dec 26 10:05:00 host sshd[200]: Accepted password for deploy from 203.0.113.99 port 51000 ssh2\n"
	if err := os.WriteFile(logPath, []byte(rotated), 0o600); err != nil {
		t.Fatalf("truncate auth.log: %v", err)
	}
	events = w.Scan(ctx)
	if len(events) != 1 || events[0].Kind != "ssh_login_anomaly" || events[0].Fingerprint != "ssh_login:deploy:203.0.113.99" {
		t.Fatalf("expected ssh_login_anomaly after log rotation, got %+v", events)
	}
}

func TestProcAndServiceWatcher(t *testing.T) {
	dir := t.TempDir()
	unitDir := filepath.Join(dir, "systemd")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatalf("mkdir unitDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(unitDir, "ssh.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatalf("write ssh.service: %v", err)
	}

	rs := rules.Default()
	rs.Detectors.Service.UnitDirs = []string{unitDir}
	rs.Detectors.Process.SuspiciousNamePatterns = []string{"xmrig"}
	rs.Whitelist.ProcessNames = []string{"sshd"}
	rs, err := compileTestRules(rs, dir)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}

	w := NewProcServiceWatcher(rs)
	fakeProcs := []ProcInfo{
		{PID: 100, Name: "sshd", ExePath: "/tmp/sshd"},
	}
	w.listProcs = func() []ProcInfo { return fakeProcs }

	procSync, svcSync := w.InitBaselines()
	if len(procSync.Items) != 1 || len(svcSync.Items) != 1 {
		t.Fatalf("unexpected initial baselines: proc=%d svc=%d", len(procSync.Items), len(svcSync.Items))
	}

	// Add a suspicious process and a new systemd service unit.
	fakeProcs = append(fakeProcs, ProcInfo{PID: 999, Name: "worker", ExePath: "/tmp/xmrig"})
	if err := os.WriteFile(filepath.Join(unitDir, "backdoor.service"), []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatalf("write backdoor.service: %v", err)
	}

	events := w.Scan()
	if len(events) != 2 {
		t.Fatalf("expected 2 events (suspicious_process + new_service), got %d: %+v", len(events), events)
	}
	if events[0].Kind != "suspicious_process" || events[0].Severity != "critical" {
		t.Fatalf("unexpected process event: %+v", events[0])
	}
	if events[1].Kind != "new_service" || events[1].Severity != "high" {
		t.Fatalf("unexpected service event: %+v", events[1])
	}
}

func compileTestRules(rs *rules.RuleSet, dir string) (*rules.RuleSet, error) {
	// Round-trip through rules.Load via JSON so internal compiled sets/maps are populated.
	p := filepath.Join(dir, "compiled-rules.yaml")
	var sb strings.Builder
	sb.WriteString("version: 1\nwhitelist:\n  ips:\n")
	for _, ip := range rs.Whitelist.IPs {
		sb.WriteString("    - \"" + ip + "\"\n")
	}
	sb.WriteString("  process_names:\n")
	for _, pn := range rs.Whitelist.ProcessNames {
		sb.WriteString("    - \"" + pn + "\"\n")
	}
	sb.WriteString("  ssh_key_fingerprints:\n")
	for _, fp := range rs.Whitelist.SSHKeyFingerprints {
		sb.WriteString("    - \"" + fp + "\"\n")
	}
	sb.WriteString("detectors:\n  ssh_key:\n    enabled: true\n    watch_paths:\n")
	for _, wp := range rs.Detectors.SSHKey.WatchPaths {
		sb.WriteString("      - \"" + filepath.ToSlash(wp) + "\"\n")
	}
	sb.WriteString("  auth_log:\n    enabled: true\n    log_path: \"" + filepath.ToSlash(rs.Detectors.AuthLog.LogPath) + "\"\n")
	sb.WriteString("    use_journald_fallback: false\n")
	sb.WriteString("    brute_force_threshold: 5\n")
	sb.WriteString("    brute_force_window_sec: 300\n")
	sb.WriteString("  process:\n    enabled: true\n    suspicious_name_patterns:\n")
	for _, pat := range rs.Detectors.Process.SuspiciousNamePatterns {
		sb.WriteString("      - \"" + pat + "\"\n")
	}
	sb.WriteString("  service:\n    enabled: true\n    unit_dirs:\n")
	for _, d := range rs.Detectors.Service.UnitDirs {
		sb.WriteString("      - \"" + filepath.ToSlash(d) + "\"\n")
	}
	if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
		return nil, err
	}
	return rules.Load(p)
}
