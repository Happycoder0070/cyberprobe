package detector

import (
	"crypto/sha256"
	"encoding/hex"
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

const maxBaselineItems = 256

// ProcInfo holds lightweight metadata about a running process.
type ProcInfo struct {
	PID     int    `json:"pid"`
	Name    string `json:"name"`
	ExePath string `json:"exe_path,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

// ServiceInfo holds lightweight metadata about a systemd service unit.
type ServiceInfo struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// ProcServiceWatcher captures initial process/service baselines and detects suspicious processes or new units.
type ProcServiceWatcher struct {
	rules       *rules.RuleSet
	initialized bool
	listProcs   func() []ProcInfo

	procBaseline    map[string]ProcInfo    // key: proc:<name>:<exePath>
	serviceBaseline map[string]ServiceInfo // key: unitName
	alertedProcs    map[string]int64       // debounce per fingerprint
}

func NewProcServiceWatcher(rs *rules.RuleSet) *ProcServiceWatcher {
	return &ProcServiceWatcher{
		rules:           rs,
		listProcs:       listProcesses,
		procBaseline:    make(map[string]ProcInfo),
		serviceBaseline: make(map[string]ServiceInfo),
		alertedProcs:    make(map[string]int64),
	}
}

func procFingerprint(p ProcInfo) string {
	return "proc:" + strings.TrimSpace(p.Name) + ":" + strings.TrimSpace(p.ExePath)
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func (w *ProcServiceWatcher) scanServices() map[string]ServiceInfo {
	found := make(map[string]ServiceInfo)
	for _, dir := range w.rules.Detectors.Service.UnitDirs {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			full := filepath.Join(dir, name)
			if !entry.IsDir() && strings.HasSuffix(name, ".service") {
				if _, exists := found[name]; !exists {
					found[name] = ServiceInfo{Name: name, Path: full}
				}
				continue
			}
			// Inspect *.wants/*.service one level deep.
			if entry.IsDir() && strings.HasSuffix(name, ".wants") {
				subEntries, err := os.ReadDir(full)
				if err != nil {
					continue
				}
				for _, sub := range subEntries {
					subName := sub.Name()
					if !strings.HasSuffix(subName, ".service") {
						continue
					}
					if _, exists := found[subName]; !exists {
						found[subName] = ServiceInfo{Name: subName, Path: filepath.Join(full, subName)}
					}
				}
			}
		}
	}
	return found
}

// InitBaselines silently snapshots running processes and systemd services.
func (w *ProcServiceWatcher) InitBaselines() (procSync protocol.BaselineSyncPayload, svcSync protocol.BaselineSyncPayload) {
	procSync = protocol.BaselineSyncPayload{Kind: "process"}
	svcSync = protocol.BaselineSyncPayload{Kind: "service"}

	w.procBaseline = make(map[string]ProcInfo)
	procs := w.listProcs()
	procKeys := make([]string, 0, len(procs))
	for _, p := range procs {
		if strings.TrimSpace(p.Name) == "" {
			continue
		}
		fp := procFingerprint(p)
		if _, exists := w.procBaseline[fp]; exists {
			continue
		}
		w.procBaseline[fp] = p
		procKeys = append(procKeys, fp)
	}
	sort.Strings(procKeys)
	if len(procKeys) > maxBaselineItems {
		procKeys = procKeys[:maxBaselineItems]
	}
	for _, fp := range procKeys {
		p := w.procBaseline[fp]
		raw, _ := json.Marshal(map[string]string{
			"name":     p.Name,
			"exe_path": p.ExePath,
		})
		procSync.Items = append(procSync.Items, protocol.BaselineItem{
			Kind:        "process",
			Fingerprint: shortHash(fp),
			PayloadJSON: string(raw),
		})
	}

	w.serviceBaseline = w.scanServices()
	svcKeys := make([]string, 0, len(w.serviceBaseline))
	for name := range w.serviceBaseline {
		svcKeys = append(svcKeys, name)
	}
	sort.Strings(svcKeys)
	if len(svcKeys) > maxBaselineItems {
		svcKeys = svcKeys[:maxBaselineItems]
	}
	for _, name := range svcKeys {
		s := w.serviceBaseline[name]
		raw, _ := json.Marshal(s)
		svcSync.Items = append(svcSync.Items, protocol.BaselineItem{
			Kind:        "service",
			Fingerprint: "service:" + s.Name,
			PayloadJSON: string(raw),
		})
	}

	w.initialized = true
	return procSync, svcSync
}

// Scan inspects live processes and systemd unit directories against rules and baselines.
func (w *ProcServiceWatcher) Scan() []protocol.SecurityEventPayload {
	if !w.initialized {
		_, _ = w.InitBaselines()
		return nil
	}
	now := time.Now().UTC().Unix()
	var events []protocol.SecurityEventPayload

	if w.rules.Detectors.Process.Enabled {
		for _, p := range w.listProcs() {
			if strings.TrimSpace(p.Name) == "" {
				continue
			}
			fp := procFingerprint(p)
			if ruleMatched, suspicious := w.rules.MatchSuspiciousProcess(p.Name, p.ExePath, p.Cmdline); suspicious {
				if last, ok := w.alertedProcs[fp]; ok && now-last < 300 {
					continue
				}
				w.alertedProcs[fp] = now
				raw, _ := json.Marshal(map[string]any{
					"pid":      p.PID,
					"name":     p.Name,
					"exe_path": p.ExePath,
					"rule":     ruleMatched,
				})
				events = append(events, protocol.SecurityEventPayload{
					Kind:        "suspicious_process",
					Severity:    "critical",
					Fingerprint: fp,
					Summary:     fmt.Sprintf("Suspicious process %q (exe=%s, matched=%s)", p.Name, p.ExePath, ruleMatched),
					RawJSON:     string(raw),
					TS:          now,
				})
				continue
			}

			if w.rules.Detectors.Process.AlertOnNewBaselineDiff {
				if _, known := w.procBaseline[fp]; !known && !w.rules.IsWhitelistedProcess(p.Name, p.ExePath) {
					w.procBaseline[fp] = p
					raw, _ := json.Marshal(map[string]any{
						"pid":      p.PID,
						"name":     p.Name,
						"exe_path": p.ExePath,
					})
					events = append(events, protocol.SecurityEventPayload{
						Kind:        "new_process",
						Severity:    "warn",
						Fingerprint: fp,
						Summary:     fmt.Sprintf("New process observed outside baseline: %q (%s)", p.Name, p.ExePath),
						RawJSON:     string(raw),
						TS:          now,
					})
				}
			}
		}
		if len(w.alertedProcs) > 512 {
			for k, ts := range w.alertedProcs {
				if now-ts > 600 {
					delete(w.alertedProcs, k)
				}
			}
		}
	}

	if w.rules.Detectors.Service.Enabled && w.rules.Detectors.Service.AlertOnNewService {
		current := w.scanServices()
		for name, info := range current {
			if _, known := w.serviceBaseline[name]; known {
				continue
			}
			w.serviceBaseline[name] = info
			if w.rules.IsWhitelistedService(name) {
				continue
			}
			raw, _ := json.Marshal(info)
			events = append(events, protocol.SecurityEventPayload{
				Kind:        "new_service",
				Severity:    "high",
				Fingerprint: "service:" + name,
				Summary:     fmt.Sprintf("New systemd service unit detected: %s (%s)", name, info.Path),
				RawJSON:     string(raw),
				TS:          now,
			})
		}
	}

	return events
}
