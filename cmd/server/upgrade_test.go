package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/Happycoder0070/cyberprobe/internal/auth"
	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/storage"
	"github.com/Happycoder0070/cyberprobe/internal/updater"
)

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestM4UpgradeRejectsBadPackageAndAutoRollbacksOnRestartFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Ephemeral Ed25519 release signing keypair.
	pubKey, privKey, err := updater.GenerateSigningKeypair()
	if err != nil {
		t.Fatalf("GenerateSigningKeypair: %v", err)
	}

	oldBinary := []byte("OLD_AGENT_BINARY_V1")
	newBinary := []byte("NEW_AGENT_BINARY_V2")
	badBinary := []byte("TAMPERED_PAYLOAD")
	newSHA := sha256HexBytes(newBinary)
	newSig, err := updater.SignSHA256(privKey, newSHA)
	if err != nil {
		t.Fatalf("SignSHA256: %v", err)
	}

	// 2. Mock Release + Mirror HTTP server.
	releaseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad-pkg":
			_, _ = w.Write(badBinary)
		case "/primary-503":
			http.Error(w, "primary unavailable", http.StatusServiceUnavailable)
		case "/mirror-good":
			_, _ = w.Write(newBinary)
		default:
			http.NotFound(w, r)
		}
	}))
	defer releaseSrv.Close()

	// 3. Start CyberProbe Server.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "m4.db")
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	cfg := defaultConfig()
	passHash, _ := auth.HashPassword("TestAdminPass!2026")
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
	httpClient := &http.Client{Jar: jar, Timeout: 5 * time.Second}

	resp, err := httpClient.Post(ts.URL+"/api/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"TestAdminPass!2026"}`))
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	var sessionCookie string
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c.String()
		}
	}
	_ = resp.Body.Close()

	resp, err = httpClient.Post(ts.URL+"/api/nodes", "application/json", strings.NewReader(`{"name":"debian-upg-node"}`))
	if err != nil {
		t.Fatalf("create node failed: %v", err)
	}
	var createRes struct {
		Node  storage.Node `json:"node"`
		Token string       `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&createRes)
	_ = resp.Body.Close()

	uiConn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/ws/ui", &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{sessionCookie}},
	})
	if err != nil {
		t.Fatalf("dial /ws/ui: %v", err)
	}
	defer func() { _ = uiConn.Close(websocket.StatusNormalClosure, "done") }()

	agentConn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/ws/agent", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + createRes.Token}},
	})
	if err != nil {
		t.Fatalf("dial /ws/agent: %v", err)
	}
	defer func() { _ = agentConn.Close(websocket.StatusNormalClosure, "done") }()

	// 4. Attach a real updater wired to a temp target binary on disk.
	binPath := filepath.Join(dir, "cyberprobe-agent")
	if err := os.WriteFile(binPath, oldBinary, 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	var failRestart atomic.Bool
	failRestart.Store(true)
	upd := updater.New(updater.Options{
		BinaryPath:      binPath,
		PublicKeyBase64: pubKey,
		HealthCheckFunc: func(context.Context, string, string) error { return nil },
		RestartFunc: func(context.Context, string) error {
			if failRestart.Load() {
				return errors.New("simulated systemd restart failure")
			}
			return nil
		},
	})

	// Run minimal agent receive loop forwarding upgrade_cmd -> updater -> upgrade_status.
	go func() {
		for {
			var env protocol.Envelope
			if err := wsjson.Read(ctx, agentConn, &env); err != nil {
				return
			}
			if env.Type != protocol.TypeUpgradeCmd {
				continue
			}
			cmd, err := protocol.DecodePayload[protocol.UpgradeCmdPayload](env)
			if err != nil {
				continue
			}
			upd.Execute(ctx, updater.Request{
				JobID:         cmd.JobID,
				TargetVersion: cmd.TargetVersion,
				AssetURL:      cmd.AssetURL,
				MirrorURLs:    cmd.MirrorURLs,
				SHA256:        cmd.SHA256,
				Signature:     cmd.Signature,
			}, func(state, errMsg string) {
				statusEnv, _ := protocol.NewEnvelope(protocol.TypeUpgradeStatus, 0, protocol.UpgradeStatusPayload{
					JobID:    cmd.JobID,
					State:    state,
					ErrorMsg: errMsg,
					Version:  cmd.TargetVersion,
				})
				_ = wsjson.Write(ctx, agentConn, statusEnv)
			})
		}
	}()

	triggerAndWaitTerminal := func(payload map[string]any) storage.UpgradeJob {
		t.Helper()
		b, _ := json.Marshal(payload)
		r, err := httpClient.Post(ts.URL+"/api/nodes/"+createRes.Node.ID+"/upgrade", "application/json", strings.NewReader(string(b)))
		if err != nil {
			t.Fatalf("POST upgrade: %v", err)
		}
		if r.StatusCode != http.StatusAccepted {
			t.Fatalf("expected 202 Accepted, got %d", r.StatusCode)
		}
		var res struct {
			Job storage.UpgradeJob `json:"job"`
		}
		_ = json.NewDecoder(r.Body).Decode(&res)
		_ = r.Body.Close()

		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			j, err := store.GetUpgradeJob(ctx, res.Job.ID)
			if err == nil && (j.State == storage.UpgradeStateFailed || j.State == storage.UpgradeStateRolledBack || j.State == storage.UpgradeStateSucceeded) {
				return j
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for terminal state on job %s", res.Job.ID)
		return storage.UpgradeJob{}
	}

	// Case A: Bad package (wrong SHA-256) rejected; binary untouched.
	jobA := triggerAndWaitTerminal(map[string]any{
		"target_version": "0.5.0",
		"asset_url":      releaseSrv.URL + "/bad-pkg",
		"sha256":         newSHA,
		"signature":      newSig,
	})
	if jobA.State != storage.UpgradeStateFailed || !strings.Contains(jobA.ErrorMsg, "sha256 mismatch") {
		t.Fatalf("expected failed sha256 mismatch for bad package, got %+v", jobA)
	}
	if cur, _ := os.ReadFile(binPath); string(cur) != string(oldBinary) {
		t.Fatalf("binary modified on bad package: %q", string(cur))
	}

	// Case B: Primary returns 503 -> mirror fallback succeeds -> simulated restart failure -> auto rollback.
	jobB := triggerAndWaitTerminal(map[string]any{
		"target_version": "0.5.0",
		"asset_url":      releaseSrv.URL + "/primary-503",
		"mirror_urls":    []string{releaseSrv.URL + "/mirror-good"},
		"sha256":         newSHA,
		"signature":      newSig,
	})
	if jobB.State != storage.UpgradeStateRolledBack || !strings.Contains(jobB.ErrorMsg, "simulated systemd restart failure") {
		t.Fatalf("expected rolled_back with restart error reason, got %+v", jobB)
	}
	if cur, _ := os.ReadFile(binPath); string(cur) != string(oldBinary) {
		t.Fatalf("binary NOT rolled back to old version: got %q", string(cur))
	}

	// Case C: Mirror fallback + healthy restart -> succeeds and replaces binary.
	failRestart.Store(false)
	jobC := triggerAndWaitTerminal(map[string]any{
		"target_version": "0.5.0",
		"asset_url":      releaseSrv.URL + "/primary-503",
		"mirror_urls":    []string{releaseSrv.URL + "/mirror-good"},
		"sha256":         newSHA,
		"signature":      newSig,
	})
	if jobC.State != storage.UpgradeStateSucceeded {
		t.Fatalf("expected succeeded upgrade, got %+v", jobC)
	}
	if cur, _ := os.ReadFile(binPath); string(cur) != string(newBinary) {
		t.Fatalf("expected new binary content %q, got %q", string(newBinary), string(cur))
	}

	// Confirm UI WebSocket received upgrade_status events.
	var sawRolledBack, sawSucceeded bool
	uiDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(uiDeadline) && (!sawRolledBack || !sawSucceeded) {
		rCtx, rCancel := context.WithTimeout(ctx, 300*time.Millisecond)
		var uev UIEvent
		err := wsjson.Read(rCtx, uiConn, &uev)
		rCancel()
		if err != nil {
			break
		}
		if uev.Type == "upgrade_status" && uev.UpgradeJob != nil {
			if uev.UpgradeJob.State == storage.UpgradeStateRolledBack {
				sawRolledBack = true
			}
			if uev.UpgradeJob.State == storage.UpgradeStateSucceeded {
				sawSucceeded = true
			}
		}
	}
	if !sawRolledBack || !sawSucceeded {
		t.Fatalf("expected UI WS to observe both rolled_back (%v) and succeeded (%v)", sawRolledBack, sawSucceeded)
	}
}
