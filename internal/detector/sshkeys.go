package detector

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/rules"
)

const maxSSHCommentLen = 64

var knownSSHKeyTypes = map[string]struct{}{
	"ssh-ed25519":                        {},
	"ssh-rsa":                            {},
	"ecdsa-sha2-nistp256":                {},
	"ecdsa-sha2-nistp384":                {},
	"ecdsa-sha2-nistp521":                {},
	"sk-ssh-ed25519@openssh.com":         {},
	"sk-ecdsa-sha2-nistp256@openssh.com": {},
}

// SSHKeyRecord stores only sanitized metadata and OpenSSH SHA-256 fingerprint (never raw key blob).
type SSHKeyRecord struct {
	Path        string `json:"path"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
}

// ParseAuthorizedKeys parses an OpenSSH authorized_keys file into sanitized fingerprint records.
func ParseAuthorizedKeys(path string, data []byte) []SSHKeyRecord {
	var out []SSHKeyRecord
	scanner := bufio.NewScanner(bytes.NewReader(data))
	// Support long RSA keys safely without unbounded allocations.
	scanner.Buffer(make([]byte, 4096), 64*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := splitAuthorizedKeyLine(line)
		keyIdx := -1
		for i, f := range fields {
			if _, ok := knownSSHKeyTypes[f]; ok {
				keyIdx = i
				break
			}
		}
		if keyIdx < 0 || keyIdx+1 >= len(fields) {
			continue
		}
		keyType := fields[keyIdx]
		rawBlobB64 := fields[keyIdx+1]
		blob, err := base64.StdEncoding.DecodeString(rawBlobB64)
		if err != nil || len(blob) == 0 {
			continue
		}
		sum := sha256.Sum256(blob)
		fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

		comment := ""
		if keyIdx+2 < len(fields) {
			comment = sanitizeComment(strings.Join(fields[keyIdx+2:], " "))
		}
		out = append(out, SSHKeyRecord{
			Path:        path,
			KeyType:     keyType,
			Fingerprint: fp,
			Comment:     comment,
		})
	}
	return out
}

// splitAuthorizedKeyLine splits on whitespace while respecting quoted OpenSSH option prefixes.
func splitAuthorizedKeyLine(line string) []string {
	var fields []string
	var buf strings.Builder
	inQuote := false
	escaped := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			buf.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuote {
			buf.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			buf.WriteByte(ch)
			continue
		}
		if !inQuote && (ch == ' ' || ch == '\t') {
			if buf.Len() > 0 {
				fields = append(fields, buf.String())
				buf.Reset()
			}
			continue
		}
		buf.WriteByte(ch)
	}
	if buf.Len() > 0 {
		fields = append(fields, buf.String())
	}
	return fields
}

func sanitizeComment(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	runes := []rune(s)
	if len(runes) > maxSSHCommentLen {
		return string(runes[:maxSSHCommentLen])
	}
	return s
}

// SSHKeyWatcher tracks authorized_keys baselines and emits fingerprint-only add/remove events.
type SSHKeyWatcher struct {
	rules       *rules.RuleSet
	initialized bool
	baseline    map[string]SSHKeyRecord // key: path + "|" + fingerprint
}

func NewSSHKeyWatcher(rs *rules.RuleSet) *SSHKeyWatcher {
	return &SSHKeyWatcher{
		rules:    rs,
		baseline: make(map[string]SSHKeyRecord),
	}
}

func (w *SSHKeyWatcher) collectCurrent() map[string]SSHKeyRecord {
	found := make(map[string]SSHKeyRecord)
	seenPaths := make(map[string]struct{})

	for _, pattern := range w.rules.Detectors.SSHKey.WatchPaths {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		matches, err := filepath.Glob(pattern)
		if err != nil || len(matches) == 0 {
			// Also check direct path in case pattern has no metacharacters or glob errored.
			if _, statErr := os.Stat(pattern); statErr == nil {
				matches = []string{pattern}
			}
		}
		for _, path := range matches {
			if _, dup := seenPaths[path]; dup {
				continue
			}
			seenPaths[path] = struct{}{}
			info, err := os.Stat(path)
			if err != nil || info.IsDir() || info.Size() > 1024*1024 {
				continue
			}
			data, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			for _, rec := range ParseAuthorizedKeys(path, data) {
				found[sshKeyMapKey(rec.Path, rec.Fingerprint)] = rec
			}
		}
	}
	return found
}

func sshKeyMapKey(path, fp string) string {
	return path + "|" + fp
}

// InitBaseline captures the current SSH keys silently without generating alerts.
func (w *SSHKeyWatcher) InitBaseline() protocol.BaselineSyncPayload {
	current := w.collectCurrent()
	w.baseline = current
	w.initialized = true

	keys := make([]string, 0, len(current))
	for k := range current {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	items := make([]protocol.BaselineItem, 0, len(keys))
	for _, k := range keys {
		rec := current[k]
		raw, _ := json.Marshal(rec)
		items = append(items, protocol.BaselineItem{
			Kind:        "ssh_key",
			Fingerprint: rec.Fingerprint,
			PayloadJSON: string(raw),
		})
	}
	return protocol.BaselineSyncPayload{
		Kind:  "ssh_key",
		Items: items,
	}
}

// Scan compares current authorized_keys against the baseline and returns sanitized diff events.
func (w *SSHKeyWatcher) Scan() []protocol.SecurityEventPayload {
	if !w.rules.Detectors.SSHKey.Enabled {
		return nil
	}
	if !w.initialized {
		_ = w.InitBaseline()
		return nil
	}

	current := w.collectCurrent()
	now := time.Now().UTC().Unix()
	var events []protocol.SecurityEventPayload

	addSev := strings.TrimSpace(w.rules.Detectors.SSHKey.Severity)
	if addSev == "" {
		addSev = "high"
	}

	for k, rec := range current {
		if _, existed := w.baseline[k]; existed {
			continue
		}
		if w.rules.IsWhitelistedSSHKey(rec.Fingerprint) {
			w.baseline[k] = rec
			continue
		}
		raw, _ := json.Marshal(rec)
		summary := fmt.Sprintf("SSH key added (%s %s) in %s", rec.KeyType, rec.Fingerprint, rec.Path)
		if rec.Comment != "" {
			summary += fmt.Sprintf(" [%s]", rec.Comment)
		}
		events = append(events, protocol.SecurityEventPayload{
			Kind:        "ssh_key_added",
			Severity:    addSev,
			Fingerprint: rec.Fingerprint,
			Summary:     summary,
			RawJSON:     string(raw),
			TS:          now,
		})
		w.baseline[k] = rec
	}

	for k, rec := range w.baseline {
		if _, stillPresent := current[k]; stillPresent {
			continue
		}
		if w.rules.IsWhitelistedSSHKey(rec.Fingerprint) {
			delete(w.baseline, k)
			continue
		}
		raw, _ := json.Marshal(rec)
		summary := fmt.Sprintf("SSH key removed (%s %s) from %s", rec.KeyType, rec.Fingerprint, rec.Path)
		if rec.Comment != "" {
			summary += fmt.Sprintf(" [%s]", rec.Comment)
		}
		events = append(events, protocol.SecurityEventPayload{
			Kind:        "ssh_key_removed",
			Severity:    "warn",
			Fingerprint: rec.Fingerprint,
			Summary:     summary,
			RawJSON:     string(raw),
			TS:          now,
		})
		delete(w.baseline, k)
	}

	return events
}
