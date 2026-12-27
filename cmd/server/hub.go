package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/Happycoder0070/cyberprobe/internal/auth"
	"github.com/Happycoder0070/cyberprobe/internal/notify"
	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/storage"
)

const (
	maxAgentFrameBytes    = 64 * 1024
	wsWriteTimeout        = 10 * time.Second
	uiClientQueueSize     = 64
	uiMetricThrottleEvery = 900 * time.Millisecond
)

// UIEvent is an incremental state update pushed to authenticated dashboard tabs.
type UIEvent struct {
	Type           string                  `json:"type"`
	NodeID         string                  `json:"node_id"`
	Node           *storage.Node           `json:"node,omitempty"`
	Metric         *storage.MetricRaw      `json:"metric,omitempty"`
	MonthlyTraffic *storage.MonthlyTraffic `json:"monthly_traffic,omitempty"`
	Event          *storage.SecurityEvent  `json:"event,omitempty"`
	UpgradeJob     *storage.UpgradeJob     `json:"upgrade_job,omitempty"`
	TS             int64                   `json:"ts"`
}

type uiSubscriber struct {
	ch chan UIEvent
}

type agentSession struct {
	conn   *websocket.Conn
	cancel context.CancelFunc
}

// Hub manages active outbound WebSocket connections from Debian agents
// and fans out throttled incremental state deltas to dashboard UI subscribers.
type Hub struct {
	store            *storage.Store
	notifier         notify.Notifier
	eventDedupSec    int64
	heartbeatTimeout time.Duration
	rawRetention     time.Duration
	hourlyRetention  time.Duration
	trafficLoc       *time.Location

	mu    sync.RWMutex
	conns map[string]*agentSession

	uiMu           sync.RWMutex
	uiSubs         map[*uiSubscriber]struct{}
	lastMetricPush map[string]time.Time
}

func NewHub(store *storage.Store, cfg Config) *Hub {
	return NewHubWithNotifier(store, cfg, notify.NoopNotifier{})
}

func NewHubWithNotifier(store *storage.Store, cfg Config, notifier notify.Notifier) *Hub {
	if notifier == nil {
		notifier = notify.NoopNotifier{}
	}
	dedupSec := int64(cfg.EventDedupSec)
	if dedupSec < 0 {
		dedupSec = 300
	}
	trafficLoc, err := cfg.TrafficLocation()
	if err != nil {
		trafficLoc = time.UTC
	}
	return &Hub{
		store:            store,
		notifier:         notifier,
		eventDedupSec:    dedupSec,
		heartbeatTimeout: cfg.heartbeatTimeout(),
		rawRetention:     time.Duration(cfg.RawRetentionDays) * 24 * time.Hour,
		hourlyRetention:  time.Duration(cfg.HourlyRetentionDays) * 24 * time.Hour,
		trafficLoc:       trafficLoc,
		conns:            make(map[string]*agentSession),
		uiSubs:           make(map[*uiSubscriber]struct{}),
		lastMetricPush:   make(map[string]time.Time),
	}
}

// CurrentTrafficMonth returns the current calendar month (YYYY-MM) in the configured traffic timezone.
func (h *Hub) CurrentTrafficMonth() string {
	return h.trafficMonthForTS(time.Now().UTC().Unix())
}

func (h *Hub) trafficMonthForTS(ts int64) string {
	loc := h.trafficLoc
	if loc == nil {
		loc = time.UTC
	}
	return time.Unix(ts, 0).In(loc).Format("2006-01")
}

// ConnectedCount returns the number of currently active agent WebSocket sessions.
func (h *Hub) ConnectedCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.conns)
}

// SendUpgradeCmd pushes a signed upgrade command to a currently connected agent session.
func (h *Hub) SendUpgradeCmd(ctx context.Context, nodeID string, cmd protocol.UpgradeCmdPayload) error {
	h.mu.RLock()
	sess, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok {
		return errors.New("node is offline")
	}
	env, err := protocol.NewEnvelope(protocol.TypeUpgradeCmd, 0, cmd)
	if err != nil {
		return err
	}
	wCtx, cancel := context.WithTimeout(ctx, wsWriteTimeout)
	defer cancel()
	return wsjson.Write(wCtx, sess.conn, env)
}

// DisconnectNode immediately terminates a live agent session (e.g. on revoke, rotate, or delete)
// without blocking the HTTP control-plane handler on peer close handshakes.
func (h *Hub) DisconnectNode(nodeID, reason string) bool {
	h.mu.Lock()
	sess, ok := h.conns[nodeID]
	if ok {
		delete(h.conns, nodeID)
	}
	h.mu.Unlock()
	if !ok {
		return false
	}
	sess.cancel()
	go func() {
		_ = sess.conn.Close(websocket.StatusPolicyViolation, reason)
	}()
	return true
}

// BroadcastUI pushes an incremental event to all connected UI subscribers without blocking.
func (h *Hub) BroadcastUI(ev UIEvent) {
	if ev.TS == 0 {
		ev.TS = time.Now().UTC().Unix()
	}
	h.uiMu.RLock()
	for sub := range h.uiSubs {
		select {
		case sub.ch <- ev:
		default:
			// Drop delta for slow browser tab rather than backpressuring agent telemetry.
		}
	}
	h.uiMu.RUnlock()
}

func (h *Hub) broadcastMetricThrottled(m storage.MetricRaw, mt *storage.MonthlyTraffic) {
	now := time.Now()
	h.uiMu.Lock()
	if last, ok := h.lastMetricPush[m.NodeID]; ok && now.Sub(last) < uiMetricThrottleEvery {
		h.uiMu.Unlock()
		return
	}
	h.lastMetricPush[m.NodeID] = now
	h.uiMu.Unlock()

	metricCopy := m
	var trafficCopy *storage.MonthlyTraffic
	if mt != nil {
		cp := *mt
		trafficCopy = &cp
	}
	h.BroadcastUI(UIEvent{
		Type:           "node_metrics",
		NodeID:         m.NodeID,
		Metric:         &metricCopy,
		MonthlyTraffic: trafficCopy,
		TS:             m.TS,
	})
}

// CloseAll gracefully closes all active agent and UI WebSocket connections during shutdown.
func (h *Hub) CloseAll() {
	h.mu.Lock()
	for nodeID, sess := range h.conns {
		sess.cancel()
		_ = sess.conn.CloseNow()
		delete(h.conns, nodeID)
	}
	h.mu.Unlock()

	h.uiMu.Lock()
	for sub := range h.uiSubs {
		close(sub.ch)
		delete(h.uiSubs, sub)
	}
	h.uiMu.Unlock()
}

// HandleUIWS serves an authenticated incremental WebSocket stream for the Cyberpunk dashboard.
func (h *Hub) HandleUIWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		log.Printf("[ui-ws] accept failed: %v", err)
		return
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "bye") }()
	conn.SetReadLimit(4096)

	sub := &uiSubscriber{ch: make(chan UIEvent, uiClientQueueSize)}
	h.uiMu.Lock()
	h.uiSubs[sub] = struct{}{}
	h.uiMu.Unlock()

	defer func() {
		h.uiMu.Lock()
		delete(h.uiSubs, sub)
		h.uiMu.Unlock()
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// Drain control/close frames so browser disconnects are observed promptly.
	go func() {
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				cancel()
				return
			}
		}
	}()

	pingTicker := time.NewTicker(25 * time.Second)
	defer pingTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pingTicker.C:
			pCtx, pCancel := context.WithTimeout(ctx, 5*time.Second)
			err := conn.Ping(pCtx)
			pCancel()
			if err != nil {
				return
			}
		case ev, ok := <-sub.ch:
			if !ok {
				return
			}
			wCtx, wCancel := context.WithTimeout(ctx, wsWriteTimeout)
			err := wsjson.Write(wCtx, conn, ev)
			wCancel()
			if err != nil {
				return
			}
		}
	}
}

// HandleAgentWS authenticates an agent via Bearer token and serves its persistent WS session.
func (h *Hub) HandleAgentWS(w http.ResponseWriter, r *http.Request) {
	plainToken := auth.ExtractBearerToken(r.Header.Get("Authorization"))
	if plainToken == "" {
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return
	}

	tokenHash := auth.HashToken(plainToken)
	node, err := h.store.FindActiveNodeByTokenHash(r.Context(), tokenHash)
	if err != nil {
		if errors.Is(err, storage.ErrNodeNotFound) {
			log.Printf("[ws] rejected unauthorized connection token=%s remote=%s", auth.MaskToken(plainToken), r.RemoteAddr)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		log.Printf("[ws] auth lookup error: %v", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		log.Printf("[ws] accept failed node=%s: %v", node.ID, err)
		return
	}
	conn.SetReadLimit(maxAgentFrameBytes)

	sessCtx, sessCancel := context.WithCancel(r.Context())
	defer sessCancel()

	sess := &agentSession{conn: conn, cancel: sessCancel}
	h.registerConn(node.ID, sess)
	defer h.unregisterConn(node.ID, sess)

	log.Printf("[ws] agent connected node=%s name=%q", node.ID, node.Name)
	h.serveAgentLoop(sessCtx, node, conn)
	log.Printf("[ws] agent disconnected node=%s name=%q", node.ID, node.Name)
}

func (h *Hub) registerConn(nodeID string, sess *agentSession) {
	h.mu.Lock()
	if prev, ok := h.conns[nodeID]; ok && prev != sess {
		prev.cancel()
		go func(c *websocket.Conn) {
			_ = c.Close(websocket.StatusPolicyViolation, "replaced by newer connection")
		}(prev.conn)
	}
	h.conns[nodeID] = sess
	h.mu.Unlock()
}

func (h *Hub) unregisterConn(nodeID string, sess *agentSession) {
	isCurrent := false
	h.mu.Lock()
	if cur, ok := h.conns[nodeID]; ok && cur == sess {
		delete(h.conns, nodeID)
		isCurrent = true
	}
	h.mu.Unlock()

	if isCurrent {
		_ = sess.conn.Close(websocket.StatusNormalClosure, "bye")
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := h.store.MarkNodeOffline(ctx, nodeID); err != nil {
			log.Printf("[ws] mark node offline error node=%s: %v", nodeID, err)
		} else if updated, err := h.store.GetNodeByID(ctx, nodeID); err == nil {
			h.BroadcastUI(UIEvent{
				Type:   "node_offline",
				NodeID: nodeID,
				Node:   &updated,
			})
		}
	}
}

func (h *Hub) serveAgentLoop(ctx context.Context, node storage.Node, conn *websocket.Conn) {
	for {
		readCtx, cancel := context.WithTimeout(ctx, h.heartbeatTimeout)
		var env protocol.Envelope
		err := wsjson.Read(readCtx, conn, &env)
		cancel()
		if err != nil {
			if ctx.Err() == nil &&
				websocket.CloseStatus(err) != websocket.StatusNormalClosure &&
				websocket.CloseStatus(err) != websocket.StatusGoingAway {
				log.Printf("[ws] read ended node=%s: %v", node.ID, err)
			}
			return
		}

		if err := h.handleEnvelope(ctx, node, conn, env); err != nil {
			log.Printf("[ws] handle %q failed node=%s: %v", env.Type, node.ID, err)
			h.sendError(ctx, conn, env.Seq, "process_error", err.Error())
		}
	}
}

func (h *Hub) handleEnvelope(ctx context.Context, node storage.Node, conn *websocket.Conn, env protocol.Envelope) error {
	now := time.Now().UTC().Unix()

	switch env.Type {
	case protocol.TypeHello:
		payload, err := protocol.DecodePayload[protocol.HelloPayload](env)
		if err != nil {
			return err
		}
		if err := h.store.UpdateNodeHello(ctx, node.ID, payload.OSArch, payload.AgentVersion, now); err != nil {
			return err
		}
		if updated, err := h.store.GetNodeByID(ctx, node.ID); err == nil {
			h.BroadcastUI(UIEvent{
				Type:   "node_online",
				NodeID: node.ID,
				Node:   &updated,
				TS:     now,
			})
		}
		log.Printf("[ws] hello node=%s os_arch=%s version=%s", node.ID, payload.OSArch, payload.AgentVersion)
		return h.sendAck(ctx, conn, env.Seq)

	case protocol.TypeHeartbeat:
		if _, err := protocol.DecodePayload[protocol.HeartbeatPayload](env); err != nil {
			return err
		}
		if err := h.store.UpdateNodeHeartbeat(ctx, node.ID, now); err != nil {
			return err
		}
		if updated, err := h.store.GetNodeByID(ctx, node.ID); err == nil {
			h.BroadcastUI(UIEvent{
				Type:   "node_online",
				NodeID: node.ID,
				Node:   &updated,
				TS:     now,
			})
		}
		return h.sendAck(ctx, conn, env.Seq)

	case protocol.TypeMetrics:
		payload, err := protocol.DecodePayload[protocol.MetricsPayload](env)
		if err != nil {
			return err
		}
		ts := payload.TS
		if ts <= 0 {
			ts = now
		}
		sample := storage.MetricRaw{
			NodeID:     node.ID,
			TS:         ts,
			CPUPct:     payload.CPUPct,
			MemUsedMB:  payload.MemUsedMB,
			MemTotalMB: payload.MemTotalMB,
			DiskPct:    payload.DiskPct,
			Load1:      payload.Load1,
			NetRxBps:   payload.NetRxBps,
			NetTxBps:   payload.NetTxBps,
		}
		month := h.trafficMonthForTS(ts)
		monthlyTraffic, err := h.store.InsertMetricRawWithTraffic(ctx, sample, month, payload.NetRxTotalBytes, payload.NetTxTotalBytes)
		if err != nil {
			return err
		}
		h.broadcastMetricThrottled(sample, monthlyTraffic)
		return h.sendAck(ctx, conn, env.Seq)

	case protocol.TypeBaselineSync:
		payload, err := protocol.DecodePayload[protocol.BaselineSyncPayload](env)
		if err != nil {
			return err
		}
		records := make([]storage.BaselineRecord, 0, len(payload.Items))
		for _, item := range payload.Items {
			kind := item.Kind
			if kind == "" {
				kind = payload.Kind
			}
			records = append(records, storage.BaselineRecord{
				NodeID:      node.ID,
				Kind:        kind,
				Fingerprint: item.Fingerprint,
				PayloadJSON: item.PayloadJSON,
				UpdatedAt:   now,
			})
		}
		if err := h.store.UpsertBaselines(ctx, node.ID, payload.Kind, records); err != nil {
			return err
		}
		log.Printf("[ws] baseline synced node=%s kind=%s count=%d", node.ID, payload.Kind, len(records))
		return h.sendAck(ctx, conn, env.Seq)

	case protocol.TypeSecurityEvent:
		payload, err := protocol.DecodePayload[protocol.SecurityEventPayload](env)
		if err != nil {
			return err
		}
		ts := payload.TS
		if ts <= 0 {
			ts = now
		}
		ev := storage.SecurityEvent{
			NodeID:      node.ID,
			Kind:        payload.Kind,
			Severity:    payload.Severity,
			Fingerprint: payload.Fingerprint,
			Summary:     payload.Summary,
			RawJSON:     payload.RawJSON,
			Status:      storage.EventStatusOpen,
			CreatedAt:   ts,
		}
		saved, deduplicated, err := h.store.InsertSecurityEvent(ctx, ev, h.eventDedupSec)
		if err != nil {
			return err
		}
		if !deduplicated {
			nodeName := node.Name
			if latest, nErr := h.store.GetNodeByID(ctx, node.ID); nErr == nil {
				nodeName = latest.Name
			}
			saved.NodeName = nodeName
			h.BroadcastUI(UIEvent{
				Type:   "security_event",
				NodeID: node.ID,
				Event:  &saved,
				TS:     saved.CreatedAt,
			})
			h.notifier.Enqueue(notify.Alert{
				NodeID:      node.ID,
				NodeName:    nodeName,
				Kind:        saved.Kind,
				Severity:    saved.Severity,
				Fingerprint: saved.Fingerprint,
				Summary:     saved.Summary,
				TS:          saved.CreatedAt,
			})
			log.Printf("[sec] alert node=%s kind=%s sev=%s fp=%s", node.ID, saved.Kind, saved.Severity, saved.Fingerprint)
		}
		return h.sendAck(ctx, conn, env.Seq)

	case protocol.TypeUpgradeStatus:
		payload, err := protocol.DecodePayload[protocol.UpgradeStatusPayload](env)
		if err != nil {
			return err
		}
		updated, err := h.store.UpdateUpgradeJobState(ctx, payload.JobID, payload.State, payload.ErrorMsg)
		if err != nil {
			return err
		}
		h.BroadcastUI(UIEvent{
			Type:       "upgrade_status",
			NodeID:     node.ID,
			UpgradeJob: &updated,
			TS:         updated.UpdatedAt,
		})
		if payload.State == storage.UpgradeStateRolledBack || payload.State == storage.UpgradeStateFailed {
			sev := "warn"
			if payload.State == storage.UpgradeStateFailed {
				sev = "high"
			}
			h.notifier.Enqueue(notify.Alert{
				NodeID:      node.ID,
				NodeName:    updated.NodeName,
				Kind:        "upgrade_" + payload.State,
				Severity:    sev,
				Fingerprint: "upgrade:" + updated.ID + ":" + payload.State,
				Summary:     "Upgrade to " + updated.TargetVersion + " " + payload.State + ": " + payload.ErrorMsg,
				TS:          updated.UpdatedAt,
			})
		}
		log.Printf("[upg] job=%s node=%s state=%s err=%q", updated.ID, node.ID, updated.State, updated.ErrorMsg)
		return h.sendAck(ctx, conn, env.Seq)

	default:
		h.sendError(ctx, conn, env.Seq, "unknown_type", "unsupported message type")
		return nil
	}
}

func (h *Hub) sendAck(ctx context.Context, conn *websocket.Conn, refSeq uint64) error {
	env, err := protocol.NewEnvelope(protocol.TypeAck, 0, protocol.AckPayload{
		RefSeq: refSeq,
		Status: "ok",
	})
	if err != nil {
		return err
	}
	writeCtx, cancel := context.WithTimeout(ctx, wsWriteTimeout)
	defer cancel()
	return wsjson.Write(writeCtx, conn, env)
}

func (h *Hub) sendError(ctx context.Context, conn *websocket.Conn, refSeq uint64, code, msg string) {
	env, err := protocol.NewEnvelope(protocol.TypeError, refSeq, protocol.ErrorPayload{
		Code:    code,
		Message: msg,
	})
	if err != nil {
		return
	}
	writeCtx, cancel := context.WithTimeout(ctx, wsWriteTimeout)
	defer cancel()
	_ = wsjson.Write(writeCtx, conn, env)
}

// RunJanitor periodically marks stale nodes offline, rolls up hourly metrics, and purges expired rows.
func (h *Hub) RunJanitor(ctx context.Context, cleanupInterval time.Duration) {
	staleTicker := time.NewTicker(15 * time.Second)
	cleanupTicker := time.NewTicker(cleanupInterval)
	defer staleTicker.Stop()
	defer cleanupTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-staleTicker.C:
			cutoff := time.Now().UTC().Add(-h.heartbeatTimeout).Unix()
			if n, err := h.store.MarkStaleNodesOffline(ctx, cutoff); err != nil {
				log.Printf("[janitor] stale check failed: %v", err)
			} else if n > 0 {
				log.Printf("[janitor] marked %d stale node(s) offline", n)
			}
		case <-cleanupTicker.C:
			now := time.Now().UTC()
			currentHourTS := (now.Unix() / 3600) * 3600
			if rolled, err := h.store.AggregateMetricsHourly(ctx, currentHourTS); err != nil {
				log.Printf("[janitor] hourly rollup failed: %v", err)
			} else if rolled > 0 {
				log.Printf("[janitor] rolled up %d hourly metric bucket(s)", rolled)
			}

			rawCutoff := now.Add(-h.rawRetention).Unix()
			hourlyCutoff := now.Add(-h.hourlyRetention).Unix()
			rawDel, hourlyDel, err := h.store.CleanupExpiredMetrics(ctx, rawCutoff, hourlyCutoff)
			if err != nil {
				log.Printf("[janitor] ttl cleanup failed: %v", err)
			} else if rawDel > 0 || hourlyDel > 0 {
				log.Printf("[janitor] ttl cleanup removed raw=%d hourly=%d", rawDel, hourlyDel)
			}
		}
	}
}
