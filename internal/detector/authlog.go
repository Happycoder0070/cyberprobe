package detector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/rules"
)

const (
	maxAuthBytesPerTick = 256 * 1024
	maxTrackedFailIPs   = 1024
)

var (
	reAccepted    = regexp.MustCompile(`Accepted\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)`)
	reFailedPass  = regexp.MustCompile(`Failed\s+password\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)`)
	reInvalidUser = regexp.MustCompile(`Invalid\s+user\s+(\S+)\s+from\s+(\S+)`)
)

// AuthEvent represents a parsed sshd authentication event.
type AuthEvent struct {
	Action string `json:"action"` // accepted, failed, invalid_user
	Method string `json:"method,omitempty"`
	User   string `json:"user"`
	IP     string `json:"ip"`
	Port   string `json:"port,omitempty"`
}

// ParseAuthLogLine extracts sshd accepted/failed/invalid-user events from a syslog or journald line.
func ParseAuthLogLine(line string) (AuthEvent, bool) {
	if m := reAccepted.FindStringSubmatch(line); len(m) == 5 {
		return AuthEvent{
			Action: "accepted",
			Method: m[1],
			User:   m[2],
			IP:     m[3],
			Port:   m[4],
		}, true
	}
	if m := reFailedPass.FindStringSubmatch(line); len(m) == 4 {
		return AuthEvent{
			Action: "failed",
			User:   m[1],
			IP:     m[2],
			Port:   m[3],
		}, true
	}
	if m := reInvalidUser.FindStringSubmatch(line); len(m) == 3 {
		return AuthEvent{
			Action: "invalid_user",
			User:   m[1],
			IP:     m[2],
		}, true
	}
	return AuthEvent{}, false
}

// AuthLogWatcher incrementally tails /var/log/auth.log (primary) or journald (Debian 12/13 fallback).
type AuthLogWatcher struct {
	rules          *rules.RuleSet
	seeded         bool
	fileOffset     int64
	journalCursor  string
	failedByIP     map[string][]time.Time
	lastJournalErr bool
}

func NewAuthLogWatcher(rs *rules.RuleSet) *AuthLogWatcher {
	return &AuthLogWatcher{
		rules:      rs,
		failedByIP: make(map[string][]time.Time),
	}
}

// Seed positions the log cursor at the current end so historical entries do not flood alerts.
func (w *AuthLogWatcher) Seed(ctx context.Context) {
	if !w.rules.Detectors.AuthLog.Enabled {
		w.seeded = true
		return
	}
	logPath := strings.TrimSpace(w.rules.Detectors.AuthLog.LogPath)
	if logPath != "" {
		if info, err := os.Stat(logPath); err == nil && !info.IsDir() {
			w.fileOffset = info.Size()
			w.seeded = true
			return
		}
	}
	if w.rules.Detectors.AuthLog.UseJournaldFallback && runtime.GOOS == "linux" {
		if cur, _, err := w.readJournald(ctx, 1, ""); err == nil && cur != "" {
			w.journalCursor = cur
		}
	}
	w.seeded = true
}

// Scan reads new lines since the last cursor position and emits anomalous login / brute-force events.
func (w *AuthLogWatcher) Scan(ctx context.Context) []protocol.SecurityEventPayload {
	if !w.rules.Detectors.AuthLog.Enabled {
		return nil
	}
	if !w.seeded {
		w.Seed(ctx)
		return nil
	}

	var lines []string
	logPath := strings.TrimSpace(w.rules.Detectors.AuthLog.LogPath)
	if logPath != "" {
		if info, err := os.Stat(logPath); err == nil && !info.IsDir() {
			lines = w.readFileIncremental(logPath, info.Size())
			return w.processLines(lines)
		}
	}

	if w.rules.Detectors.AuthLog.UseJournaldFallback && runtime.GOOS == "linux" {
		cur, jLines, err := w.readJournald(ctx, w.rules.Detectors.AuthLog.MaxLinesPerTick, w.journalCursor)
		if err != nil {
			w.lastJournalErr = true
			return nil
		}
		w.lastJournalErr = false
		if cur != "" {
			w.journalCursor = cur
		}
		lines = jLines
	}

	return w.processLines(lines)
}

func (w *AuthLogWatcher) readFileIncremental(path string, fileSize int64) []string {
	// Handle log rotation / truncation cleanly.
	if fileSize < w.fileOffset {
		w.fileOffset = 0
	}
	if fileSize == w.fileOffset {
		return nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	if _, err := f.Seek(w.fileOffset, io.SeekStart); err != nil {
		return nil
	}

	maxLines := w.rules.Detectors.AuthLog.MaxLinesPerTick
	limited := io.LimitReader(f, maxAuthBytesPerTick)
	data, err := io.ReadAll(limited)
	if err != nil || len(data) == 0 {
		return nil
	}

	// Only consume up to the last newline so partial trailing lines are re-read cleanly next tick.
	lastNL := bytes.LastIndexByte(data, '\n')
	if lastNL < 0 {
		if len(data) < maxAuthBytesPerTick {
			return nil
		}
		// Line exceeded cap; advance past chunk to avoid stalling.
		w.fileOffset += int64(len(data))
		return []string{string(data)}
	}

	chunk := data[:lastNL+1]
	scanner := bufio.NewScanner(bytes.NewReader(chunk))
	scanner.Buffer(make([]byte, 4096), 64*1024)

	var lines []string
	var consumed int64
	for scanner.Scan() {
		lineBytes := scanner.Bytes()
		// Account for newline (either \n or \r\n).
		consumed += int64(len(lineBytes)) + 1
		if consumed < int64(len(chunk)) && chunk[consumed-1] == '\r' {
			consumed++
		}
		lines = append(lines, string(lineBytes))
		if len(lines) >= maxLines {
			break
		}
	}

	if len(lines) >= maxLines && consumed <= int64(len(chunk)) {
		w.fileOffset += consumed
	} else {
		w.fileOffset += int64(len(chunk))
	}
	return lines
}

func (w *AuthLogWatcher) readJournald(ctx context.Context, maxLines int, afterCursor string) (cursor string, lines []string, err error) {
	if _, lookErr := exec.LookPath("journalctl"); lookErr != nil {
		return "", nil, lookErr
	}
	if maxLines <= 0 {
		maxLines = 400
	}

	args := []string{
		"--no-pager",
		"-o", "short-iso",
		"-t", "sshd",
		"--show-cursor",
		"-n", strconv.Itoa(maxLines),
	}
	if afterCursor != "" {
		args = append(args, "--after-cursor="+afterCursor)
	}

	jCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(jCtx, "journalctl", args...)
	out, err := cmd.Output()
	if err != nil {
		return "", nil, err
	}

	scanner := bufio.NewScanner(bytes.NewReader(out))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "-- cursor: ") {
			cursor = strings.TrimSpace(strings.TrimPrefix(line, "-- cursor: "))
			continue
		}
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "-- ") {
			continue
		}
		lines = append(lines, line)
	}
	return cursor, lines, nil
}

func (w *AuthLogWatcher) processLines(lines []string) []protocol.SecurityEventPayload {
	if len(lines) == 0 {
		return nil
	}
	now := time.Now().UTC()
	nowUnix := now.Unix()
	window := time.Duration(w.rules.Detectors.AuthLog.BruteForceWindowSec) * time.Second
	threshold := w.rules.Detectors.AuthLog.BruteForceThreshold
	var events []protocol.SecurityEventPayload

	for _, line := range lines {
		ev, ok := ParseAuthLogLine(line)
		if !ok {
			continue
		}
		if w.rules.IsWhitelistedIP(ev.IP) {
			continue
		}

		switch ev.Action {
		case "accepted":
			raw, _ := json.Marshal(ev)
			if ev.User == "root" && w.rules.Detectors.AuthLog.AlertOnRootLogin {
				events = append(events, protocol.SecurityEventPayload{
					Kind:        "root_login",
					Severity:    "critical",
					Fingerprint: "root_login:" + ev.IP,
					Summary:     fmt.Sprintf("Root SSH login (%s) from %s", ev.Method, ev.IP),
					RawJSON:     string(raw),
					TS:          nowUnix,
				})
				continue
			}
			if w.rules.Detectors.AuthLog.AlertOnNonWhitelistedIP && !w.rules.IsWhitelistedUser(ev.User) {
				events = append(events, protocol.SecurityEventPayload{
					Kind:        "ssh_login_anomaly",
					Severity:    "high",
					Fingerprint: fmt.Sprintf("ssh_login:%s:%s", ev.User, ev.IP),
					Summary:     fmt.Sprintf("SSH login for user %q (%s) from non-whitelisted IP %s", ev.User, ev.Method, ev.IP),
					RawJSON:     string(raw),
					TS:          nowUnix,
				})
			}

		case "failed", "invalid_user":
			if len(w.failedByIP) >= maxTrackedFailIPs {
				w.pruneFailedMap(now.Add(-window))
				if len(w.failedByIP) >= maxTrackedFailIPs {
					continue
				}
			}
			cutoff := now.Add(-window)
			list := w.failedByIP[ev.IP]
			kept := list[:0]
			for _, ts := range list {
				if ts.After(cutoff) {
					kept = append(kept, ts)
				}
			}
			kept = append(kept, now)
			w.failedByIP[ev.IP] = kept

			if len(kept) >= threshold {
				raw, _ := json.Marshal(map[string]any{
					"ip":       ev.IP,
					"last_user": ev.User,
					"attempts": len(kept),
					"window_s": w.rules.Detectors.AuthLog.BruteForceWindowSec,
				})
				events = append(events, protocol.SecurityEventPayload{
					Kind:        "ssh_brute_force",
					Severity:    "high",
					Fingerprint: "ssh_brute:" + ev.IP,
					Summary:     fmt.Sprintf("SSH brute-force suspected from %s (%d attempts in %ds)", ev.IP, len(kept), w.rules.Detectors.AuthLog.BruteForceWindowSec),
					RawJSON:     string(raw),
					TS:          nowUnix,
				})
				// Reset window for this IP after raising alert to avoid per-line flooding.
				delete(w.failedByIP, ev.IP)
			}
		}
	}

	return events
}

func (w *AuthLogWatcher) pruneFailedMap(cutoff time.Time) {
	for ip, list := range w.failedByIP {
		kept := list[:0]
		for _, ts := range list {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(w.failedByIP, ip)
		} else {
			w.failedByIP[ip] = kept
		}
	}
}
