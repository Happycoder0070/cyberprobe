package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/Happycoder0070/cyberprobe/internal/collector"
	"github.com/Happycoder0070/cyberprobe/internal/detector"
	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/updater"
)

const (
	dialTimeout    = 15 * time.Second
	writeTimeout   = 10 * time.Second
	maxBackoff     = 30 * time.Second
	initialBackoff = 1 * time.Second
)

// Client maintains an outbound-only persistent WebSocket session to cyberprobe-server.
type Client struct {
	cfg            Config
	collector      collector.Collector
	detector       *detector.Engine
	updater        *updater.Updater
	version        string
	seq            atomic.Uint64
	upgradeRunning atomic.Bool
	baselineCached []protocol.BaselineSyncPayload
	baselineInit   bool
}

func NewClient(cfg Config, col collector.Collector, det *detector.Engine, upd *updater.Updater, version string) *Client {
	return &Client{
		cfg:       cfg,
		collector: col,
		detector:  det,
		updater:   upd,
		version:   version,
	}
}

// Run continuously connects to the control plane with exponential backoff until ctx is canceled.
func (c *Client) Run(ctx context.Context) {
	backoff := initialBackoff

	for {
		if ctx.Err() != nil {
			return
		}

		sessionStart := time.Now()
		err := c.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}

		if time.Since(sessionStart) > 30*time.Second {
			backoff = initialBackoff
		}
		if isAuthRejected(err) || websocket.CloseStatus(err) == websocket.StatusPolicyViolation {
			backoff = maxBackoff
			log.Printf("[agent] token rejected or revoked (%v); cooling down %s before retry", err, backoff)
		} else {
			log.Printf("[agent] session ended (%v); reconnecting in %s", err, backoff)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (c *Client) runOnce(ctx context.Context) error {
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: c.cfg.TLSInsecureSkipVerify, //nolint:gosec // explicit opt-in for self-signed lab setups
			},
		},
	}

	opts := &websocket.DialOptions{
		HTTPClient: httpClient,
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + c.cfg.Token},
		},
		CompressionMode: websocket.CompressionDisabled,
	}

	conn, resp, err := websocket.Dial(dialCtx, c.cfg.ServerURL, opts)
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return &authRejectedError{err: fmt.Errorf("server rejected token (401 unauthorized - token may be revoked)")}
		}
		return fmt.Errorf("dial %s: %w", c.cfg.ServerURL, err)
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "agent stopping") }()
	conn.SetReadLimit(64 * 1024)

	log.Printf("[agent] connected to %s", c.cfg.ServerURL)

	// Send initial hello handshake.
	if err := c.send(ctx, conn, protocol.TypeHello, protocol.HelloPayload{
		OSArch:       runtime.GOOS + "/" + runtime.GOARCH,
		AgentVersion: c.version,
	}); err != nil {
		return fmt.Errorf("send hello: %w", err)
	}

	// If this process just came up from an atomic upgrade restart, report success and clean backup.
	if marker, ok := updater.ConsumePendingUpgrade(c.cfg.Upgrade.BinaryPath, c.version); ok {
		log.Printf("[agent] reporting post-restart upgrade success job=%s version=%s", marker.JobID, c.version)
		_ = c.send(ctx, conn, protocol.TypeUpgradeStatus, protocol.UpgradeStatusPayload{
			JobID:   marker.JobID,
			State:   updater.StateSucceeded,
			Version: c.version,
		})
	}

	// Reader goroutine drains server acknowledgements and handles upgrade commands.
	readErrCh := make(chan error, 1)
	sessionCtx, sessionCancel := context.WithCancel(ctx)
	defer sessionCancel()

	go func() {
		for {
			var env protocol.Envelope
			if err := wsjson.Read(sessionCtx, conn, &env); err != nil {
				readErrCh <- err
				return
			}
			switch env.Type {
			case protocol.TypeError:
				if ep, err := protocol.DecodePayload[protocol.ErrorPayload](env); err == nil {
					log.Printf("[agent] server error code=%s msg=%s", ep.Code, ep.Message)
				}
			case protocol.TypeUpgradeCmd:
				cmd, err := protocol.DecodePayload[protocol.UpgradeCmdPayload](env)
				if err != nil {
					log.Printf("[agent] invalid upgrade_cmd payload: %v", err)
					continue
				}
				c.handleUpgradeCmd(sessionCtx, conn, cmd)
			}
		}
	}()

	collectTicker := time.NewTicker(c.cfg.collectInterval())
	heartbeatTicker := time.NewTicker(c.cfg.heartbeatInterval())
	defer collectTicker.Stop()
	defer heartbeatTicker.Stop()

	// Report an initial heartbeat right after hello so the node shows online promptly.
	if err := c.send(sessionCtx, conn, protocol.TypeHeartbeat, protocol.HeartbeatPayload{
		UptimeSec: c.collector.UptimeSec(),
	}); err != nil {
		return fmt.Errorf("send initial heartbeat: %w", err)
	}

	// Capture initial silent baselines once per agent process and sync them on connect.
	if c.detector != nil {
		if !c.baselineInit {
			c.baselineCached = c.detector.InitBaselines(sessionCtx)
			c.baselineInit = true
		}
		for _, syncPayload := range c.baselineCached {
			if err := c.send(sessionCtx, conn, protocol.TypeBaselineSync, syncPayload); err != nil {
				return fmt.Errorf("send baseline sync (%s): %w", syncPayload.Kind, err)
			}
		}
	}

	detectTicker := time.NewTicker(c.cfg.detectInterval())
	defer detectTicker.Stop()

	for {
		select {
		case <-sessionCtx.Done():
			return sessionCtx.Err()
		case readErr := <-readErrCh:
			return fmt.Errorf("read loop: %w", readErr)
		case <-heartbeatTicker.C:
			if err := c.send(sessionCtx, conn, protocol.TypeHeartbeat, protocol.HeartbeatPayload{
				UptimeSec: c.collector.UptimeSec(),
			}); err != nil {
				return fmt.Errorf("send heartbeat: %w", err)
			}
		case <-detectTicker.C:
			if c.detector == nil {
				continue
			}
			for _, ev := range c.detector.Tick(sessionCtx) {
				if err := c.send(sessionCtx, conn, protocol.TypeSecurityEvent, ev); err != nil {
					return fmt.Errorf("send security event (%s): %w", ev.Kind, err)
				}
			}
		case <-collectTicker.C:
			sample, err := c.collector.Collect(sessionCtx)
			if err != nil {
				log.Printf("[agent] collect metrics failed: %v", err)
				continue
			}
			payload := protocol.MetricsPayload{
				TS:              sample.TS,
				CPUPct:          sample.CPUPct,
				MemUsedMB:       sample.MemUsedMB,
				MemTotalMB:      sample.MemTotalMB,
				DiskPct:         sample.DiskPct,
				Load1:           sample.Load1,
				NetRxBps:        sample.NetRxBps,
				NetTxBps:        sample.NetTxBps,
				NetRxTotalBytes: sample.NetRxTotalBytes,
				NetTxTotalBytes: sample.NetTxTotalBytes,
			}
			if err := c.send(sessionCtx, conn, protocol.TypeMetrics, payload); err != nil {
				return fmt.Errorf("send metrics: %w", err)
			}
		}
	}
}

func (c *Client) handleUpgradeCmd(ctx context.Context, conn *websocket.Conn, cmd protocol.UpgradeCmdPayload) {
	if c.updater == nil {
		_ = c.send(ctx, conn, protocol.TypeUpgradeStatus, protocol.UpgradeStatusPayload{
			JobID:    cmd.JobID,
			State:    updater.StateFailed,
			ErrorMsg: "updater is not configured on agent",
			Version:  c.version,
		})
		return
	}
	if !c.upgradeRunning.CompareAndSwap(false, true) {
		_ = c.send(ctx, conn, protocol.TypeUpgradeStatus, protocol.UpgradeStatusPayload{
			JobID:    cmd.JobID,
			State:    updater.StateFailed,
			ErrorMsg: "another upgrade is already in progress",
			Version:  c.version,
		})
		return
	}
	go func() {
		defer c.upgradeRunning.Store(false)
		req := updater.Request{
			JobID:         cmd.JobID,
			TargetVersion: cmd.TargetVersion,
			AssetURL:      cmd.AssetURL,
			MirrorURLs:    cmd.MirrorURLs,
			SHA256:        cmd.SHA256,
			Signature:     cmd.Signature,
		}
		res := c.updater.Execute(ctx, req, func(state, errMsg string) {
			if err := c.send(ctx, conn, protocol.TypeUpgradeStatus, protocol.UpgradeStatusPayload{
				JobID:    cmd.JobID,
				State:    state,
				ErrorMsg: errMsg,
				Version:  cmd.TargetVersion,
			}); err != nil {
				log.Printf("[agent] report upgrade_status (%s) failed: %v", state, err)
			}
		})
		log.Printf("[agent] upgrade job=%s finished state=%s err=%q", cmd.JobID, res.State, res.ErrorMsg)
	}()
}

func (c *Client) send(ctx context.Context, conn *websocket.Conn, msgType string, payload any) error {
	seq := c.seq.Add(1)
	env, err := protocol.NewEnvelope(msgType, seq, payload)
	if err != nil {
		return err
	}
	wCtx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	return wsjson.Write(wCtx, conn, env)
}

type authRejectedError struct {
	err error
}

func (e *authRejectedError) Error() string { return e.err.Error() }
func (e *authRejectedError) Unwrap() error { return e.err }

func isAuthRejected(err error) bool {
	if err == nil {
		return false
	}
	_, ok := err.(*authRejectedError)
	return ok
}
