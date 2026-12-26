package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/Happycoder0070/cyberprobe/internal/auth"
	"github.com/Happycoder0070/cyberprobe/internal/detector"
	"github.com/Happycoder0070/cyberprobe/internal/notify"
	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/rules"
	"github.com/Happycoder0070/cyberprobe/internal/storage"
)

func syntheticSSHKeyLine(t *testing.T, comment string) (line, rawBlobB64, fp string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	const keyType = "ssh-ed25519"
	var blob []byte
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(keyType)))
	blob = append(blob, lenBuf[:]...)
	blob = append(blob, keyType...)
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(pub)))
	blob = append(blob, lenBuf[:]...)
	blob = append(blob, pub...)

	rawBlobB64 = base64.StdEncoding.EncodeToString(blob)
	sum := sha256.Sum256(blob)
	fp = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	return keyType + " " + rawBlobB64 + " " + comment, rawBlobB64, fp
}

func TestM3SSHKeyAndAnomalousLoginDedupAndTelegram(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Mock Telegram Bot API capturing outbound alerts.
	var tgMu sync.Mutex
	var tgMessages []string
	mockTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		tgMu.Lock()
		tgMessages = append(tgMessages, body.Text)
		tgMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer mockTG.Close()

	// 2. Start CyberProbe Server with SQLite WAL + TelegramNotifier.
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "m3.db")
	store, err := storage.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("storage.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	cfg := defaultConfig()
	cfg.EventDedupSec = 300
	passHash, _ := auth.HashPassword("TestAdminPass!2026")

	tgNotifier, err := notify.NewTelegramNotifier(notify.TelegramConfig{
		Enabled:     true,
		BotToken:    "FAKE_TEST_BOT_TOKEN",
		ChatID:      "999000111",
		APIBaseURL:  mockTG.URL,
		MinSeverity: "warn",
		CooldownSec: 300,
	})
	if err != nil {
		t.Fatalf("NewTelegramNotifier: %v", err)
	}
	tgNotifier.Start(ctx)
	defer tgNotifier.Close()

	hub := NewHubWithNotifier(store, cfg, tgNotifier)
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

	// Login & create node via API.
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

	resp, err = httpClient.Post(ts.URL+"/api/nodes", "application/json", strings.NewReader(`{"name":"debian-sec-node"}`))
	if err != nil {
		t.Fatalf("create node failed: %v", err)
	}
	var createRes struct {
		Node  storage.Node `json:"node"`
		Token string       `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&createRes)
	_ = resp.Body.Close()

	// Connect UI & Agent WebSockets.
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

	// 3. Prepare synthetic authorized_keys, auth.log, and external YAML rules file.
	akPath := filepath.Join(dir, "authorized_keys")
	logPath := filepath.Join(dir, "auth.log")
	rulesPath := filepath.Join(dir, "rules.yaml")

	existingKey, _, existingFP := syntheticSSHKeyLine(t, "initial@example")
	newKey, newKeyBlob, newKeyFP := syntheticSSHKeyLine(t, "untrusted@example")

	_ = os.WriteFile(akPath, []byte(existingKey+"\n"), 0o600)
	_ = os.WriteFile(logPath, []byte("Dec 26 09:00:00 host sshd[10]: Accepted publickey for root from 203.0.113.1 port 40000 ssh2\n"), 0o600)
	rulesYAML := "version: 1\n" +
		"whitelist:\n  ips:\n    - \"192.0.2.10\"\n" +
		"detectors:\n" +
		"  ssh_key:\n    enabled: true\n    watch_paths:\n      - \"" + filepath.ToSlash(akPath) + "\"\n" +
		"  auth_log:\n    enabled: true\n    log_path: \"" + filepath.ToSlash(logPath) + "\"\n    use_journald_fallback: false\n" +
		"  process:\n    enabled: false\n" +
		"  service:\n    enabled: false\n"
	_ = os.WriteFile(rulesPath, []byte(rulesYAML), 0o600)

	rs, err := rules.Load(rulesPath)
	if err != nil {
		t.Fatalf("rules.Load: %v", err)
	}
	engine := detector.NewEngine(rs)

	// Send initial baseline sync and expect 0 alerts.
	syncs := engine.InitBaselines(ctx)
	for i, s := range syncs {
		env, _ := protocol.NewEnvelope(protocol.TypeBaselineSync, uint64(i+1), s)
		if err := wsjson.Write(ctx, agentConn, env); err != nil {
			t.Fatalf("write baseline_sync: %v", err)
		}
		var ack protocol.Envelope
		if err := wsjson.Read(ctx, agentConn, &ack); err != nil {
			t.Fatalf("read baseline ack: %v", err)
		}
	}

	blCount, err := store.CountBaselines(ctx, createRes.Node.ID, "ssh_key")
	if err != nil || blCount != 1 {
		t.Fatalf("expected 1 ssh_key baseline (%s), got %d err=%v", existingFP, blCount, err)
	}

	// 4. Simulate newly added SSH key + untrusted root login + whitelisted root login.
	_ = os.WriteFile(akPath, []byte(existingKey+"\n"+newKey+"\n"), 0o600)
	f, _ := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("Dec 26 10:00:00 host sshd[101]: Accepted publickey for root from 192.0.2.10 port 50001 ssh2\n")
	_, _ = f.WriteString("Dec 26 10:00:01 host sshd[102]: Accepted publickey for root from 203.0.113.77 port 50002 ssh2\n")
	_ = f.Close()

	events := engine.Tick(ctx)
	if len(events) != 2 {
		t.Fatalf("expected 2 detected events, got %d: %+v", len(events), events)
	}
	for i, ev := range events {
		env, _ := protocol.NewEnvelope(protocol.TypeSecurityEvent, uint64(10+i), ev)
		if err := wsjson.Write(ctx, agentConn, env); err != nil {
			t.Fatalf("write security_event: %v", err)
		}
		var ack protocol.Envelope
		if err := wsjson.Read(ctx, agentConn, &ack); err != nil {
			t.Fatalf("read security_event ack: %v", err)
		}
	}

	// Duplicate event (same root_login) within dedup window must be suppressed.
	dupEnv, _ := protocol.NewEnvelope(protocol.TypeSecurityEvent, 99, events[1])
	if err := wsjson.Write(ctx, agentConn, dupEnv); err != nil {
		t.Fatalf("write duplicate event: %v", err)
	}
	var dupAck protocol.Envelope
	if err := wsjson.Read(ctx, agentConn, &dupAck); err != nil {
		t.Fatalf("read duplicate ack: %v", err)
	}

	// 5. Verify UI WebSocket received both security_event frames.
	var uiSecCount int
	for uiSecCount < 2 {
		var uev UIEvent
		if err := wsjson.Read(ctx, uiConn, &uev); err != nil {
			t.Fatalf("read ui event: %v", err)
		}
		if uev.Type == "security_event" {
			uiSecCount++
		}
	}

	// 6. Verify Telegram received exactly 2 alerts and NO raw SSH public key blob or bot token leaked.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tgMu.Lock()
		n := len(tgMessages)
		tgMu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(80 * time.Millisecond)

	tgMu.Lock()
	msgs := append([]string(nil), tgMessages...)
	tgMu.Unlock()
	if len(msgs) != 2 {
		t.Fatalf("expected exactly 2 deduplicated Telegram alerts, got %d: %v", len(msgs), msgs)
	}
	joined := strings.Join(msgs, "\n---\n")
	if !strings.Contains(joined, newKeyFP) {
		t.Fatalf("expected Telegram alerts to include SSH fingerprint %s, got %s", newKeyFP, joined)
	}
	if !strings.Contains(joined, "203.0.113.77") || strings.Contains(joined, "192.0.2.10") {
		t.Fatalf("expected alert for 203.0.113.77 and suppression for whitelisted 192.0.2.10, got %s", joined)
	}
	if strings.Contains(joined, newKeyBlob) || strings.Contains(joined, "FAKE_TEST_BOT_TOKEN") {
		t.Fatalf("sensitive raw key blob or bot token leaked into Telegram message!")
	}

	// 7. Verify API lists exactly 2 open events and PATCH acknowledges one.
	resp, err = httpClient.Get(ts.URL + "/api/security/events?status=open")
	if err != nil {
		t.Fatalf("GET /api/security/events: %v", err)
	}
	var listRes struct {
		Events    []storage.SecurityEvent `json:"events"`
		OpenCount int                     `json:"open_count"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&listRes)
	_ = resp.Body.Close()
	if listRes.OpenCount != 2 || len(listRes.Events) != 2 {
		t.Fatalf("expected 2 open events in DB, got open_count=%d len=%d", listRes.OpenCount, len(listRes.Events))
	}

	targetID := listRes.Events[0].ID
	patchReq, _ := http.NewRequest(http.MethodPatch, ts.URL+"/api/security/events/"+itoa64(targetID), bytes.NewBufferString(`{"status":"ack"}`))
	patchReq.Header.Set("Content-Type", "application/json")
	resp, err = httpClient.Do(patchReq)
	if err != nil {
		t.Fatalf("PATCH /api/security/events/{id}: %v", err)
	}
	var patchRes struct {
		Event     storage.SecurityEvent `json:"event"`
		OpenCount int                   `json:"open_count"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&patchRes)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || patchRes.Event.Status != storage.EventStatusAck || patchRes.OpenCount != 1 {
		t.Fatalf("unexpected PATCH response: status=%d res=%+v", resp.StatusCode, patchRes)
	}
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
