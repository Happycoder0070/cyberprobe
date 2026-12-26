package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestTelegramNotifierDeliveryThresholdAndCooldown(t *testing.T) {
	var mu sync.Mutex
	var received []string

	mockTG := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID string `json:"chat_id"`
			Text   string `json:"text"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		received = append(received, body.Text)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer mockTG.Close()

	const syntheticToken = "TEST_FAKE_BOT_TOKEN_DO_NOT_USE"
	notifier, err := NewTelegramNotifier(TelegramConfig{
		Enabled:     true,
		BotToken:    syntheticToken,
		ChatID:      "100000001",
		APIBaseURL:  mockTG.URL,
		MinSeverity: "warn",
		CooldownSec: 60,
	})
	if err != nil {
		t.Fatalf("NewTelegramNotifier: %v", err)
	}

	var clockMu sync.Mutex
	fakeNow := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	notifier.nowFunc = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}

	ctx, cancel := context.WithCancel(context.Background())
	notifier.Start(ctx)
	defer func() {
		cancel()
		notifier.Close()
	}()

	// 1. Info severity must be filtered out when min_severity is "warn".
	notifier.Enqueue(Alert{
		NodeID:      "node-1",
		NodeName:    "edge-demo",
		Kind:        "info_ping",
		Severity:    "info",
		Fingerprint: "info:1",
		Summary:     "should be dropped",
		TS:          fakeNow.Unix(),
	})

	// 2. Three identical critical alerts within cooldown produce only 1 Telegram POST.
	alert := Alert{
		NodeID:      "node-1",
		NodeName:    "edge-demo",
		Kind:        "root_login",
		Severity:    "critical",
		Fingerprint: "root_login:203.0.113.77",
		Summary:     "Root SSH login from 203.0.113.77",
		TS:          fakeNow.Unix(),
	}
	notifier.Enqueue(alert)
	notifier.Enqueue(alert)
	notifier.Enqueue(alert)

	waitForCount := func(want int) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			got := len(received)
			mu.Unlock()
			if got >= want {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		mu.Lock()
		got := len(received)
		mu.Unlock()
		t.Fatalf("timed out waiting for %d telegram messages, got %d", want, got)
	}

	waitForCount(1)
	time.Sleep(60 * time.Millisecond)

	mu.Lock()
	if len(received) != 1 {
		t.Fatalf("expected exactly 1 alert during cooldown, got %d", len(received))
	}
	firstMsg := received[0]
	mu.Unlock()

	if !strings.Contains(firstMsg, "CRITICAL") || !strings.Contains(firstMsg, "edge-demo") || strings.Contains(firstMsg, syntheticToken) {
		t.Fatalf("unexpected formatted message: %q", firstMsg)
	}

	// 3. Advance clock past cooldown; next identical alert delivers with merged count (2 earlier alerts).
	clockMu.Lock()
	fakeNow = fakeNow.Add(61 * time.Second)
	clockMu.Unlock()
	notifier.Enqueue(alert)
	waitForCount(2)

	mu.Lock()
	secondMsg := received[1]
	mu.Unlock()
	if !strings.Contains(secondMsg, "merged 2 earlier alerts") {
		t.Fatalf("expected merged counter in second message, got %q", secondMsg)
	}
}
