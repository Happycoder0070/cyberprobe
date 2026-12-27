package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/Happycoder0070/cyberprobe/internal/auth"
	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/storage"
)

func TestHubAgentAuthHelloHeartbeatAndMetrics(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "hub-test.db")
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	plainToken, tokenHash, err := auth.GenerateNodeToken()
	if err != nil {
		t.Fatalf("GenerateNodeToken: %v", err)
	}
	node, err := store.CreateNode(ctx, "node-ws-01", "debian-test-node", tokenHash)
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	hub := NewHub(store, defaultConfig())
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws/agent", hub.HandleAgentWS)

	ts := httptest.NewServer(mux)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"

	// 1. Unauthorized dial must be rejected with 401.
	_, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer invalid-token"}},
	})
	if err == nil {
		t.Fatal("expected dial with invalid token to fail")
	}
	if resp != nil && resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized, got %d", resp.StatusCode)
	}

	// 2. Authorized dial succeeds and processes hello + heartbeat + metrics.
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + plainToken}},
	})
	if err != nil {
		t.Fatalf("authorized websocket.Dial failed: %v", err)
	}

	sendAndExpectAck := func(msgType string, seq uint64, payload any) {
		t.Helper()
		env, err := protocol.NewEnvelope(msgType, seq, payload)
		if err != nil {
			t.Fatalf("NewEnvelope(%s): %v", msgType, err)
		}
		if err := wsjson.Write(ctx, conn, env); err != nil {
			t.Fatalf("wsjson.Write(%s): %v", msgType, err)
		}
		var ack protocol.Envelope
		if err := wsjson.Read(ctx, conn, &ack); err != nil {
			t.Fatalf("wsjson.Read ack(%s): %v", msgType, err)
		}
		if ack.Type != protocol.TypeAck {
			t.Fatalf("expected ack for %s, got %q", msgType, ack.Type)
		}
		ap, err := protocol.DecodePayload[protocol.AckPayload](ack)
		if err != nil {
			t.Fatalf("DecodePayload ack: %v", err)
		}
		if ap.RefSeq != seq || ap.Status != "ok" {
			t.Fatalf("unexpected ack payload: %+v", ap)
		}
	}

	sendAndExpectAck(protocol.TypeHello, 1, protocol.HelloPayload{
		OSArch:       "linux/amd64",
		AgentVersion: "0.1.0-m1",
	})
	sendAndExpectAck(protocol.TypeHeartbeat, 2, protocol.HeartbeatPayload{
		UptimeSec: 1234,
	})
	sendAndExpectAck(protocol.TypeMetrics, 3, protocol.MetricsPayload{
		TS:         time.Now().UTC().Unix(),
		CPUPct:     14.2,
		MemUsedMB:  210.5,
		MemTotalMB: 512.0,
		DiskPct:    42.1,
		Load1:      0.18,
		NetRxBps:   2048,
		NetTxBps:   1024,
	})

	if hub.ConnectedCount() != 1 {
		t.Fatalf("expected 1 connected node, got %d", hub.ConnectedCount())
	}

	updated, err := store.FindActiveNodeByTokenHash(ctx, tokenHash)
	if err != nil {
		t.Fatalf("FindActiveNodeByTokenHash: %v", err)
	}
	if updated.Status != storage.NodeStatusOnline || updated.OSArch != "linux/amd64" || updated.AgentVersion != "0.1.0-m1" {
		t.Fatalf("unexpected node state after hello/metrics: %+v", updated)
	}

	var count int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM metrics_raw WHERE node_id = ?`, node.ID).Scan(&count); err != nil {
		t.Fatalf("query metrics_raw count: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 metric row, got %d", count)
	}

	// 3. Closing connection marks node offline cleanly.
	_ = conn.Close(websocket.StatusNormalClosure, "test done")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		n, err := store.FindActiveNodeByTokenHash(ctx, tokenHash)
		if err == nil && n.Status == storage.NodeStatusOffline && hub.ConnectedCount() == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("node did not transition to offline after disconnect")
}

func TestConfigTrafficTimezoneValidation(t *testing.T) {
	dir := t.TempDir()

	// Default UTC when omitted.
	cfgPathDefault := filepath.Join(dir, "default.yaml")
	if err := os.WriteFile(cfgPathDefault, []byte("listen_addr: \"127.0.0.1:8080\"\n"), 0o600); err != nil {
		t.Fatalf("write default config: %v", err)
	}
	cfgDefault, err := loadConfig(cfgPathDefault)
	if err != nil {
		t.Fatalf("loadConfig default failed: %v", err)
	}
	if cfgDefault.TrafficTimezone != "UTC" {
		t.Fatalf("expected default traffic_timezone UTC, got %q", cfgDefault.TrafficTimezone)
	}
	loc, err := cfgDefault.TrafficLocation()
	if err != nil || loc != time.UTC {
		t.Fatalf("expected UTC location, got %v err=%v", loc, err)
	}

	// Valid IANA timezone.
	cfgPathValid := filepath.Join(dir, "shanghai.yaml")
	if err := os.WriteFile(cfgPathValid, []byte("traffic_timezone: \"Asia/Shanghai\"\n"), 0o600); err != nil {
		t.Fatalf("write valid config: %v", err)
	}
	cfgValid, err := loadConfig(cfgPathValid)
	if err != nil {
		t.Fatalf("loadConfig Asia/Shanghai failed: %v", err)
	}
	loc, err = cfgValid.TrafficLocation()
	if err != nil || loc.String() != "Asia/Shanghai" {
		t.Fatalf("expected Asia/Shanghai location, got %v err=%v", loc, err)
	}

	// Invalid timezone returns a clear error.
	cfgPathInvalid := filepath.Join(dir, "invalid.yaml")
	if err := os.WriteFile(cfgPathInvalid, []byte("traffic_timezone: \"Mars/Olympus\"\n"), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	if _, err := loadConfig(cfgPathInvalid); err == nil || !strings.Contains(err.Error(), "invalid traffic_timezone") {
		t.Fatalf("expected invalid traffic_timezone error, got %v", err)
	}
}

func TestHubMonthlyTrafficTimezoneAndUIBroadcast(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "hub-traffic.db")
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	plainToken, tokenHash, err := auth.GenerateNodeToken()
	if err != nil {
		t.Fatalf("GenerateNodeToken: %v", err)
	}
	node, err := store.CreateNode(ctx, "node-tz-01", "edge-sh", tokenHash)
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	cfg := defaultConfig()
	cfg.TrafficTimezone = "Asia/Shanghai"
	hub := NewHub(store, cfg)
	defer hub.CloseAll()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws/agent", hub.HandleAgentWS)
	mux.HandleFunc("GET /ws/ui", hub.HandleUIWS)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	uiConn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/ws/ui", nil)
	if err != nil {
		t.Fatalf("dial /ws/ui: %v", err)
	}
	defer func() { _ = uiConn.Close(websocket.StatusNormalClosure, "done") }()

	agentConn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/ws/agent", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + plainToken}},
	})
	if err != nil {
		t.Fatalf("dial /ws/agent: %v", err)
	}
	defer func() { _ = agentConn.Close(websocket.StatusNormalClosure, "done") }()

	sendMetric := func(seq uint64, tsUnix int64, rxTotal, txTotal uint64) {
		t.Helper()
		env, err := protocol.NewEnvelope(protocol.TypeMetrics, seq, protocol.MetricsPayload{
			TS:              tsUnix,
			CPUPct:          12.0,
			MemUsedMB:       100,
			MemTotalMB:      512,
			DiskPct:         25,
			Load1:           0.1,
			NetRxBps:        512,
			NetTxBps:        256,
			NetRxTotalBytes: rxTotal,
			NetTxTotalBytes: txTotal,
		})
		if err != nil {
			t.Fatalf("NewEnvelope: %v", err)
		}
		if err := wsjson.Write(ctx, agentConn, env); err != nil {
			t.Fatalf("wsjson.Write: %v", err)
		}
		var ack protocol.Envelope
		if err := wsjson.Read(ctx, agentConn, &ack); err != nil {
			t.Fatalf("wsjson.Read ack: %v", err)
		}
	}

	// 2026-03-31T16:30:00Z is 2026-04-01T00:30:00+08:00 (2026-04 in Asia/Shanghai).
	boundaryTS := time.Date(2026, 3, 31, 16, 30, 0, 0, time.UTC).Unix()
	sendMetric(1, boundaryTS, 5_000, 8_000)

	var ev1 UIEvent
	if err := wsjson.Read(ctx, uiConn, &ev1); err != nil {
		t.Fatalf("read ui ev1: %v", err)
	}
	if ev1.Type != "node_metrics" || ev1.MonthlyTraffic == nil || ev1.MonthlyTraffic.Month != "2026-04" || ev1.MonthlyTraffic.RxBytes != 0 || ev1.MonthlyTraffic.TxBytes != 0 {
		t.Fatalf("expected baseline node_metrics for 2026-04 (0/0), got %+v", ev1)
	}

	// Wait past uiMetricThrottleEvery so the second delta is pushed over /ws/ui.
	time.Sleep(uiMetricThrottleEvery + 50*time.Millisecond)
	sendMetric(2, boundaryTS+5, 6_500, 10_500)

	var ev2 UIEvent
	if err := wsjson.Read(ctx, uiConn, &ev2); err != nil {
		t.Fatalf("read ui ev2: %v", err)
	}
	if ev2.Type != "node_metrics" || ev2.MonthlyTraffic == nil || ev2.MonthlyTraffic.Month != "2026-04" || ev2.MonthlyTraffic.RxBytes != 1_500 || ev2.MonthlyTraffic.TxBytes != 2_500 {
		t.Fatalf("expected 2026-04 rx=1500 tx=2500 on ui push, got %+v", ev2)
	}

	list, err := store.ListNodesWithLatestMetricsForMonth(ctx, "2026-04")
	if err != nil || len(list) != 1 || list[0].ID != node.ID {
		t.Fatalf("unexpected list result: %+v err=%v", list, err)
	}
	if list[0].MonthlyTraffic == nil || list[0].MonthlyTraffic.RxBytes != 1_500 || list[0].MonthlyTraffic.TxBytes != 2_500 {
		t.Fatalf("unexpected stored monthly traffic: %+v", list[0].MonthlyTraffic)
	}
}
