package main

import (
	"context"
	"net/http"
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
