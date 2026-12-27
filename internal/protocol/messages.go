package protocol

import (
	"encoding/json"
	"fmt"
	"time"
)

const (
	TypeHello         = "hello"
	TypeHeartbeat     = "heartbeat"
	TypeMetrics       = "metrics"
	TypeBaselineSync  = "baseline_sync"
	TypeSecurityEvent = "security_event"
	TypeUpgradeCmd    = "upgrade_cmd"
	TypeUpgradeStatus = "upgrade_status"
	TypeAck           = "ack"
	TypeError         = "error"
)

// Envelope is the uniform JSON frame exchanged over the Agent <-> Server WebSocket.
type Envelope struct {
	Type    string          `json:"type"`
	Seq     uint64          `json:"seq,omitempty"`
	SentAt  int64           `json:"sent_at"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// HelloPayload announces agent runtime metadata upon WebSocket connection.
type HelloPayload struct {
	OSArch       string `json:"os_arch"`
	AgentVersion string `json:"agent_version"`
}

// HeartbeatPayload keeps the connection alive and reports node uptime.
type HeartbeatPayload struct {
	UptimeSec uint64 `json:"uptime_sec,omitempty"`
}

// MetricsPayload carries a single point-in-time system resource sample.
type MetricsPayload struct {
	TS              int64   `json:"ts"`
	CPUPct          float64 `json:"cpu_pct"`
	MemUsedMB       float64 `json:"mem_used_mb"`
	MemTotalMB      float64 `json:"mem_total_mb"`
	DiskPct         float64 `json:"disk_pct"`
	Load1           float64 `json:"load1"`
	NetRxBps        int64   `json:"net_rx_bps"`
	NetTxBps        int64   `json:"net_tx_bps"`
	NetRxTotalBytes uint64  `json:"net_rx_total_bytes,omitempty"`
	NetTxTotalBytes uint64  `json:"net_tx_total_bytes,omitempty"`
}

// BaselineItem represents a single normalized baseline entry (process/service/ssh_key).
type BaselineItem struct {
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	PayloadJSON string `json:"payload_json"`
}

// BaselineSyncPayload reports a host's initial or refreshed baseline entries for one kind.
type BaselineSyncPayload struct {
	Kind  string         `json:"kind"`
	Items []BaselineItem `json:"items"`
}

// SecurityEventPayload carries a sanitized intrusion or anomaly event from an agent.
type SecurityEventPayload struct {
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Fingerprint string `json:"fingerprint"`
	Summary     string `json:"summary"`
	RawJSON     string `json:"raw_json"`
	TS          int64  `json:"ts"`
}

// UpgradeCmdPayload instructs an agent to download, verify, and atomically apply a signed release.
type UpgradeCmdPayload struct {
	JobID         string   `json:"job_id"`
	TargetVersion string   `json:"target_version"`
	AssetURL      string   `json:"asset_url"`
	MirrorURLs    []string `json:"mirror_urls,omitempty"`
	SHA256        string   `json:"sha256"`
	Signature     string   `json:"signature"`
}

// UpgradeStatusPayload reports upgrade lifecycle progress or rollback reason back to the server.
type UpgradeStatusPayload struct {
	JobID    string `json:"job_id"`
	State    string `json:"state"`
	ErrorMsg string `json:"error_msg,omitempty"`
	Version  string `json:"version,omitempty"`
}

// AckPayload confirms receipt of a client message.
type AckPayload struct {
	RefSeq uint64 `json:"ref_seq,omitempty"`
	Status string `json:"status"`
}

// ErrorPayload reports a protocol or server-side processing error.
type ErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// NewEnvelope wraps a typed payload into an Envelope stamped with current UTC Unix seconds.
func NewEnvelope(msgType string, seq uint64, payload any) (Envelope, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return Envelope{}, fmt.Errorf("marshal payload %q: %w", msgType, err)
		}
		raw = b
	}
	return Envelope{
		Type:    msgType,
		Seq:     seq,
		SentAt:  time.Now().UTC().Unix(),
		Payload: raw,
	}, nil
}

// DecodePayload unmarshals an Envelope's Payload into type T.
func DecodePayload[T any](env Envelope) (T, error) {
	var out T
	if len(env.Payload) == 0 {
		return out, fmt.Errorf("empty payload for message type %q", env.Type)
	}
	if err := json.Unmarshal(env.Payload, &out); err != nil {
		return out, fmt.Errorf("unmarshal payload for %q: %w", env.Type, err)
	}
	return out, nil
}
