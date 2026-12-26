package detector

import (
	"context"

	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/rules"
)

// Engine coordinates SSH key, auth log, process, and systemd service detectors.
type Engine struct {
	rules       *rules.RuleSet
	SSHKeys     *SSHKeyWatcher
	AuthLog     *AuthLogWatcher
	ProcService *ProcServiceWatcher
}

// NewEngine constructs a detector engine governed by the supplied external RuleSet.
func NewEngine(rs *rules.RuleSet) *Engine {
	if rs == nil {
		rs = rules.Default()
	}
	return &Engine{
		rules:       rs,
		SSHKeys:     NewSSHKeyWatcher(rs),
		AuthLog:     NewAuthLogWatcher(rs),
		ProcService: NewProcServiceWatcher(rs),
	}
}

// InitBaselines captures silent initial baselines (ssh_key, process, service)
// and seeds the auth log cursor at EOF so existing host state does not flood alerts.
func (e *Engine) InitBaselines(ctx context.Context) []protocol.BaselineSyncPayload {
	var syncs []protocol.BaselineSyncPayload

	if e.rules.Detectors.SSHKey.Enabled {
		syncs = append(syncs, e.SSHKeys.InitBaseline())
	}
	e.AuthLog.Seed(ctx)

	procSync, svcSync := e.ProcService.InitBaselines()
	if e.rules.Detectors.Process.Enabled {
		syncs = append(syncs, procSync)
	}
	if e.rules.Detectors.Service.Enabled {
		syncs = append(syncs, svcSync)
	}
	return syncs
}

// Tick executes one bounded incremental scan across all enabled detectors.
func (e *Engine) Tick(ctx context.Context) []protocol.SecurityEventPayload {
	var events []protocol.SecurityEventPayload
	events = append(events, e.SSHKeys.Scan()...)
	events = append(events, e.AuthLog.Scan(ctx)...)
	events = append(events, e.ProcService.Scan()...)
	return events
}
