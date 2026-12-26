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
		Nodes []storage.NodeSummary `json:"nodes"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listRes)
	_ = resp.Body.Close()
	if len(listRes.Nodes) != 0 {
		t.Fatalf("expected 0 nodes after delete, got %d", len(listRes.Nodes))
	}
}
