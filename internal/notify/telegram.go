package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	defaultTelegramAPIURL = "https://api.telegram.org"
	defaultQueueSize      = 128
	maxCooldownEntries    = 2048
)

// TelegramConfig controls asynchronous Telegram Bot API alert delivery.
type TelegramConfig struct {
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	BotToken    string `yaml:"bot_token" json:"bot_token"`
	ChatID      string `yaml:"chat_id" json:"chat_id"`
	APIBaseURL  string `yaml:"api_base_url" json:"api_base_url"`
	MinSeverity string `yaml:"min_severity" json:"min_severity"`
	CooldownSec int    `yaml:"cooldown_sec" json:"cooldown_sec"`
}

// Alert represents a sanitized security notification ready for outbound delivery.
type Alert struct {
	NodeID      string
	NodeName    string
	Kind        string
	Severity    string
	Fingerprint string
	Summary     string
	TS          int64
}

// Notifier dispatches security alerts asynchronously without blocking telemetry ingestion.
type Notifier interface {
	Enqueue(alert Alert)
}

// NoopNotifier discards alerts when external notification channels are disabled.
type NoopNotifier struct{}

func (NoopNotifier) Enqueue(Alert) {}

type cooldownState struct {
	lastSent time.Time
	merged   int
}

// TelegramNotifier sends severity-filtered, cooldown-deduplicated alerts to Telegram.
type TelegramNotifier struct {
	botToken   string
	chatID     string
	apiBaseURL string
	minRank    int
	cooldown   time.Duration
	client     *http.Client

	queue  chan Alert
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.Mutex
	cooldowns map[string]*cooldownState
	nowFunc  func() time.Time
}

// NewTelegramNotifier validates config and constructs a TelegramNotifier.
func NewTelegramNotifier(cfg TelegramConfig) (*TelegramNotifier, error) {
	token := strings.TrimSpace(cfg.BotToken)
	chatID := strings.TrimSpace(cfg.ChatID)
	if token == "" || chatID == "" {
		return nil, fmt.Errorf("telegram bot_token and chat_id are required when enabled")
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultTelegramAPIURL
	}
	minSev := strings.TrimSpace(cfg.MinSeverity)
	if minSev == "" {
		minSev = "warn"
	}
	cooldownSec := cfg.CooldownSec
	if cooldownSec <= 0 {
		cooldownSec = 300
	}

	return &TelegramNotifier{
		botToken:   token,
		chatID:     chatID,
		apiBaseURL: baseURL,
		minRank:    SeverityRank(minSev),
		cooldown:   time.Duration(cooldownSec) * time.Second,
		client:     &http.Client{Timeout: 10 * time.Second},
		queue:      make(chan Alert, defaultQueueSize),
		cooldowns:  make(map[string]*cooldownState),
		nowFunc:    time.Now,
	}, nil
}

// SeverityRank converts severity strings into numeric ranks for threshold filtering.
func SeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "warn", "warning", "medium":
		return 2
	case "info", "low":
		return 1
	default:
		return 2
	}
}

// Start launches the background delivery worker tied to ctx.
func (n *TelegramNotifier) Start(ctx context.Context) {
	workerCtx, cancel := context.WithCancel(ctx)
	n.cancel = cancel
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		for {
			select {
			case <-workerCtx.Done():
				return
			case alert, ok := <-n.queue:
				if !ok {
					return
				}
				n.handleAlert(workerCtx, alert)
			}
		}
	}()
}

// Close stops the background worker and waits for it to exit.
func (n *TelegramNotifier) Close() {
	if n.cancel != nil {
		n.cancel()
	}
	n.wg.Wait()
}

// Enqueue submits an alert non-blockingly after checking the configured minimum severity.
func (n *TelegramNotifier) Enqueue(alert Alert) {
	if SeverityRank(alert.Severity) < n.minRank {
		return
	}
	select {
	case n.queue <- alert:
	default:
		log.Printf("[notify] telegram queue full; dropped alert kind=%s node=%s", alert.Kind, alert.NodeID)
	}
}

func (n *TelegramNotifier) handleAlert(ctx context.Context, alert Alert) {
	now := n.nowFunc()
	key := alert.NodeID + "|" + alert.Kind + "|" + alert.Fingerprint

	merged := 0
	n.mu.Lock()
	if st, ok := n.cooldowns[key]; ok {
		if now.Sub(st.lastSent) < n.cooldown {
			st.merged++
			n.mu.Unlock()
			return
		}
		merged = st.merged
		st.lastSent = now
		st.merged = 0
	} else {
		if len(n.cooldowns) >= maxCooldownEntries {
			n.pruneCooldownsLocked(now)
		}
		n.cooldowns[key] = &cooldownState{lastSent: now}
	}
	n.mu.Unlock()

	text := formatAlertMessage(alert, merged)
	if err := n.sendMessage(ctx, text); err != nil {
		// Never include botToken or full endpoint URL in error logs.
		log.Printf("[notify] telegram send failed kind=%s node=%s: %v", alert.Kind, alert.NodeID, err)
	}
}

func (n *TelegramNotifier) pruneCooldownsLocked(now time.Time) {
	for k, st := range n.cooldowns {
		if now.Sub(st.lastSent) >= n.cooldown*2 {
			delete(n.cooldowns, k)
		}
	}
	if len(n.cooldowns) >= maxCooldownEntries {
		for k := range n.cooldowns {
			delete(n.cooldowns, k)
			if len(n.cooldowns) < maxCooldownEntries/2 {
				break
			}
		}
	}
}

func formatAlertMessage(a Alert, merged int) string {
	sev := strings.ToUpper(strings.TrimSpace(a.Severity))
	if sev == "" {
		sev = "WARN"
	}
	nodeLabel := strings.TrimSpace(a.NodeName)
	if nodeLabel == "" {
		nodeLabel = a.NodeID
	}
	ts := a.TS
	if ts <= 0 {
		ts = time.Now().UTC().Unix()
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "[CyberProbe] %s | %s\n", sev, a.Kind)
	fmt.Fprintf(&sb, "Node: %s (%s)\n", nodeLabel, a.NodeID)
	fmt.Fprintf(&sb, "Summary: %s\n", a.Summary)
	fmt.Fprintf(&sb, "Fingerprint: %s\n", a.Fingerprint)
	fmt.Fprintf(&sb, "Time: %s", time.Unix(ts, 0).UTC().Format(time.RFC3339))
	if merged > 0 {
		fmt.Fprintf(&sb, "\n(merged %d earlier alerts during cooldown)", merged)
	}
	return sb.String()
}

func (n *TelegramNotifier) sendMessage(ctx context.Context, text string) error {
	payload, err := json.Marshal(map[string]string{
		"chat_id": n.chatID,
		"text":    text,
	})
	if err != nil {
		return fmt.Errorf("marshal telegram payload: %w", err)
	}

	endpoint := n.apiBaseURL + "/bot" + n.botToken + "/sendMessage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build telegram request failed")
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := n.client.Do(req)
	if err != nil {
		// Sanitize error so the bot token inside the URL is never exposed.
		return fmt.Errorf("telegram http transport error")
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram api returned status %d", resp.StatusCode)
	}
	return nil
}
