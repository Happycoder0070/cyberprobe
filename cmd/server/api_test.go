package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/Happycoder0070/cyberprobe/internal/auth"
	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/storage"
	"github.com/Happycoder0070/cyberprobe/web"
)

func TestControlPlaneM2FullLifecycleWithoutRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "m2-api.db")
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	cfg := defaultConfig()
	passHash, err := auth.HashPassword("TestAdminPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	hub := NewHub(store, cfg)
	defer hub.CloseAll()

	sessions := auth.NewSessionManager(time.Hour)
	api := NewAPI(store, hub, sessions, "admin", passHash, "wss://probe.example.com/ws/agent")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", api.withSecurityHeaders(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(web.IndexHTML)
	}))
	mux.HandleFunc("GET /ws/agent", hub.HandleAgentWS)
	api.RegisterRoutes(mux)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}

	// 1. Embedded Cyberpunk HTML is served on "/".
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "CYBERPROBE") {
		t.Fatalf("expected embedded panel HTML, status=%d", resp.StatusCode)
	}

	// 2. Unauthenticated API access must return 401.
	resp, err = client.Get(ts.URL + "/api/nodes")
	if err != nil {
		t.Fatalf("unauth GET /api/nodes: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/nodes, got %d", resp.StatusCode)
	}

	// 3. Login with valid admin credentials.
	loginBody := `{"username":"admin","password":"TestAdminPass!2026"}`
	resp, err = client.Post(ts.URL+"/api/auth/login", "application/json", strings.NewReader(loginBody))
	if err != nil {
		t.Fatalf("POST /api/auth/login: %v", err)
	}
	var sessionCookie string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c.String()
		}
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || sessionCookie == "" {
		t.Fatalf("login failed: status=%d cookie=%q", resp.StatusCode, sessionCookie)
	}

	// 4. Connect UI WebSocket using admin session cookie.
	uiWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/ui"
	uiConn, _, err := websocket.Dial(ctx, uiWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{sessionCookie}},
	})
	if err != nil {
		t.Fatalf("dial /ws/ui: %v", err)
	}
	defer func() { _ = uiConn.Close(websocket.StatusNormalClosure, "done") }()

	// 5. Create node via API without restarting server.
	resp, err = client.Post(ts.URL+"/api/nodes", "application/json", strings.NewReader(`{"name":"debian-edge-01"}`))
	if err != nil {
		t.Fatalf("POST /api/nodes: %v", err)
	}
	var createRes struct {
		Node  storage.Node `json:"node"`
		Token string       `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&createRes); err != nil {
		t.Fatalf("decode create node response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || createRes.Node.ID == "" || !strings.HasPrefix(createRes.Token, auth.NodeTokenPrefix) {
		t.Fatalf("unexpected create node result: status=%d res=%+v", resp.StatusCode, createRes)
	}

	// Verify UI received incremental node_created event.
	var ev UIEvent
	if err := wsjson.Read(ctx, uiConn, &ev); err != nil {
		t.Fatalf("read ui node_created event: %v", err)
	}
	if ev.Type != "node_created" || ev.NodeID != createRes.Node.ID {
		t.Fatalf("expected node_created for %s, got %+v", createRes.Node.ID, ev)
	}

	// 6. Connect live Agent with newly issued token and push metrics.
	agentWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"
	agentConn, _, err := websocket.Dial(ctx, agentWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + createRes.Token}},
	})
	if err != nil {
		t.Fatalf("agent dial failed: %v", err)
	}
	defer func() { _ = agentConn.Close(websocket.StatusNormalClosure, "done") }()

	metricsEnv, _ := protocol.NewEnvelope(protocol.TypeMetrics, 1, protocol.MetricsPayload{
		TS:         time.Now().UTC().Unix(),
		CPUPct:     33.5,
		MemUsedMB:  250,
		MemTotalMB: 1024,
		DiskPct:    40.0,
		Load1:      0.32,
		NetRxBps:   4096,
		NetTxBps:   8192,
	})
	if err := wsjson.Write(ctx, agentConn, metricsEnv); err != nil {
		t.Fatalf("agent write metrics: %v", err)
	}
	var ack protocol.Envelope
	if err := wsjson.Read(ctx, agentConn, &ack); err != nil {
		t.Fatalf("agent read ack: %v", err)
	}

	// Verify UI receives incremental node_metrics event.
	if err := wsjson.Read(ctx, uiConn, &ev); err != nil {
		t.Fatalf("read ui node_metrics event: %v", err)
	}
	if ev.Type != "node_metrics" || ev.Metric == nil || ev.Metric.CPUPct != 33.5 {
		t.Fatalf("expected node_metrics cpu=33.5, got %+v", ev)
	}

	// 7. Rename node remark live without restart.
	patchReq, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/nodes/"+createRes.Node.ID, bytes.NewBufferString(`{"name":"debian-sg-prod"}`))
	patchReq.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(patchReq)
	if err != nil {
		t.Fatalf("PATCH /api/nodes/{id}: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on rename, got %d", resp.StatusCode)
	}
	if err := wsjson.Read(ctx, uiConn, &ev); err != nil || ev.Type != "node_updated" || ev.Node.Name != "debian-sg-prod" {
		t.Fatalf("expected node_updated rename event, got %+v err=%v", ev, err)
	}

	// 8. Revoke token live: active agent must be disconnected immediately and reconnect must fail with 401.
	resp, err = client.Post(ts.URL+"/api/nodes/"+createRes.Node.ID+"/revoke", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /api/nodes/{id}/revoke: %v", err)
	}
	var revokeRes struct {
		Node         storage.Node `json:"node"`
		Disconnected bool         `json:"disconnected"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&revokeRes)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || revokeRes.Node.Status != storage.NodeStatusRevoked || !revokeRes.Disconnected {
		t.Fatalf("unexpected revoke response: status=%d res=%+v", resp.StatusCode, revokeRes)
	}

	// Active agent read must error out immediately with policy violation.
	var dummy protocol.Envelope
	if err := wsjson.Read(ctx, agentConn, &dummy); err == nil {
		t.Fatal("expected active agent WS to be terminated immediately after revoke")
	}

	// Re-dialing with revoked token must return 401.
	_, dialResp, err := websocket.Dial(ctx, agentWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + createRes.Token}},
	})
	if err == nil || (dialResp != nil && dialResp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected 401 on revoked token reconnect, err=%v resp=%v", err, dialResp)
	}

	// 9. Delete node live and verify cleanup.
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/nodes/"+createRes.Node.ID, nil)
	resp, err = client.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /api/nodes/{id}: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d", resp.StatusCode)
	}

	resp, err = client.Get(ts.URL + "/api/nodes")
	if err != nil {
		t.Fatalf("GET /api/nodes after delete: %v", err)
	}
	var listRes struct {
		Nodes        []storage.NodeSummary `json:"nodes"`
		TrafficMonth string                `json:"traffic_month"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listRes)
	_ = resp.Body.Close()
	if len(listRes.Nodes) != 0 {
		t.Fatalf("expected 0 nodes after delete, got %d", len(listRes.Nodes))
	}
	if listRes.TrafficMonth == "" {
		t.Fatal("expected traffic_month to be set in /api/nodes response")
	}
}

func TestAPINodesMonthlyTrafficIncludesOfflineNodes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "traffic-api.db")
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	cfg := defaultConfig()
	cfg.TrafficTimezone = "Asia/Shanghai"
	passHash, err := auth.HashPassword("TestAdminPass!2026")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	hub := NewHub(store, cfg)
	defer hub.CloseAll()

	sessions := auth.NewSessionManager(time.Hour)
	api := NewAPI(store, hub, sessions, "admin", passHash, "wss://probe.example.com/ws/agent")

	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws/agent", hub.HandleAgentWS)
	api.RegisterRoutes(mux)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}

	resp, err := client.Post(ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"TestAdminPass!2026"}`))
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	var sessionCookie string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c.String()
		}
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || sessionCookie == "" {
		t.Fatalf("login failed: status=%d", resp.StatusCode)
	}

	uiWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/ui"
	uiConn, _, err := websocket.Dial(ctx, uiWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{sessionCookie}},
	})
	if err != nil {
		t.Fatalf("dial /ws/ui: %v", err)
	}
	defer func() { _ = uiConn.Close(websocket.StatusNormalClosure, "done") }()

	// Create node via API.
	resp, err = client.Post(ts.URL+"/api/nodes", "application/json", strings.NewReader(`{"name":"edge-traffic-api"}`))
	if err != nil {
		t.Fatalf("create node: %v", err)
	}
	var createRes struct {
		Node  storage.Node `json:"node"`
		Token string       `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&createRes); err != nil {
		t.Fatalf("decode create node: %v", err)
	}
	_ = resp.Body.Close()

	// Drain node_created event.
	var ev UIEvent
	if err := wsjson.Read(ctx, uiConn, &ev); err != nil {
		t.Fatalf("read node_created: %v", err)
	}

	// Connect agent and send baseline + delta in the server's current traffic month.
	agentWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent"
	agentConn, _, err := websocket.Dial(ctx, agentWSURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + createRes.Token}},
	})
	if err != nil {
		t.Fatalf("agent dial: %v", err)
	}

	nowTS := time.Now().UTC().Unix()
	sendMetric := func(seq uint64, rxTotal, txTotal uint64) {
		t.Helper()
		env, _ := protocol.NewEnvelope(protocol.TypeMetrics, seq, protocol.MetricsPayload{
			TS:              nowTS,
			CPUPct:          15.0,
			MemUsedMB:       128,
			MemTotalMB:      512,
			DiskPct:         20,
			Load1:           0.2,
			NetRxBps:        1024,
			NetTxBps:        2048,
			NetRxTotalBytes: rxTotal,
			NetTxTotalBytes: txTotal,
		})
		if err := wsjson.Write(ctx, agentConn, env); err != nil {
			t.Fatalf("write metric %d: %v", seq, err)
		}
		var ack protocol.Envelope
		if err := wsjson.Read(ctx, agentConn, &ack); err != nil {
			t.Fatalf("read ack %d: %v", seq, err)
		}
	}

	sendMetric(1, 10_000, 20_000)
	if err := wsjson.Read(ctx, uiConn, &ev); err != nil {
		t.Fatalf("read baseline ui event: %v", err)
	}
	if ev.Type != "node_metrics" || ev.MonthlyTraffic == nil || ev.MonthlyTraffic.Month != hub.CurrentTrafficMonth() {
		t.Fatalf("expected baseline monthly_traffic on ui event, got %+v", ev)
	}

	time.Sleep(uiMetricThrottleEvery + 50*time.Millisecond)
	sendMetric(2, 14_000, 29_000)
	if err := wsjson.Read(ctx, uiConn, &ev); err != nil {
		t.Fatalf("read delta ui event: %v", err)
	}
	if ev.MonthlyTraffic == nil || ev.MonthlyTraffic.RxBytes != 4_000 || ev.MonthlyTraffic.TxBytes != 9_000 {
		t.Fatalf("expected rx=4000 tx=9000 on ui push, got %+v", ev.MonthlyTraffic)
	}

	// Disconnect agent so node goes offline, then verify GET /api/nodes still returns its monthly traffic.
	_ = agentConn.Close(websocket.StatusNormalClosure, "bye")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		n, err := store.GetNodeByID(ctx, createRes.Node.ID)
		if err == nil && n.Status == storage.NodeStatusOffline {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	resp, err = client.Get(ts.URL + "/api/nodes")
	if err != nil {
		t.Fatalf("GET /api/nodes: %v", err)
	}
	var listRes struct {
		Nodes        []storage.NodeSummary `json:"nodes"`
		TrafficMonth string                `json:"traffic_month"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&listRes); err != nil {
		t.Fatalf("decode /api/nodes: %v", err)
	}
	_ = resp.Body.Close()

	wantMonth := hub.CurrentTrafficMonth()
	if listRes.TrafficMonth != wantMonth {
		t.Fatalf("expected traffic_month=%q, got %q", wantMonth, listRes.TrafficMonth)
	}
	if len(listRes.Nodes) != 1 {
		t.Fatalf("expected 1 node, got %d", len(listRes.Nodes))
	}
	got := listRes.Nodes[0]
	if got.Status != storage.NodeStatusOffline {
		t.Fatalf("expected node to be offline, got %q", got.Status)
	}
	if got.MonthlyTraffic == nil || got.MonthlyTraffic.Month != wantMonth || got.MonthlyTraffic.RxBytes != 4_000 || got.MonthlyTraffic.TxBytes != 9_000 {
		t.Fatalf("expected offline node monthly_traffic rx=4000 tx=9000 for %s, got %+v", wantMonth, got.MonthlyTraffic)
	}
}
