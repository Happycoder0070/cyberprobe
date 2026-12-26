package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	EventStatusOpen  = "open"
	EventStatusAck   = "ack"
	EventStatusMuted = "muted"
)

// ErrEventNotFound indicates no security event exists for the requested ID.
var ErrEventNotFound = errors.New("security event not found")

// BaselineRecord corresponds to a row in the baselines table.
type BaselineRecord struct {
	NodeID      string `json:"node_id"`
	Kind        string `json:"kind"`
	Fingerprint string `json:"fingerprint"`
	PayloadJSON string `json:"payload_json"`
	Whitelisted bool   `json:"whitelisted"`
	UpdatedAt   int64  `json:"updated_at"`
}

// SecurityEvent corresponds to a row in the security_events table joined with node name.
type SecurityEvent struct {
	ID          int64  `json:"id"`
	NodeID      string `json:"node_id"`
	NodeName    string `json:"node_name,omitempty"`
	Kind        string `json:"kind"`
	Severity    string `json:"severity"`
	Fingerprint string `json:"fingerprint"`
	Summary     string `json:"summary"`
	RawJSON     string `json:"raw_json"`
	Status      string `json:"status"`
	CreatedAt   int64  `json:"created_at"`
}

// SecurityEventFilter controls querying of security events.
type SecurityEventFilter struct {
	NodeID string
	Status string
	Limit  int
}

// UpsertBaselines stores or updates a batch of host baseline entries in a single transaction.
func (s *Store) UpsertBaselines(ctx context.Context, nodeID, kind string, items []BaselineRecord) error {
	if len(items) == 0 {
		return nil
	}
	now := time.Now().UTC().Unix()
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO baselines (node_id, kind, fingerprint, payload_json, whitelisted, updated_at)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(node_id, kind, fingerprint) DO UPDATE SET
				payload_json = excluded.payload_json,
				whitelisted = excluded.whitelisted,
				updated_at = excluded.updated_at
		`)
		if err != nil {
			return fmt.Errorf("prepare baseline upsert: %w", err)
		}
		defer func() { _ = stmt.Close() }()

		for _, item := range items {
			wl := 0
			if item.Whitelisted {
				wl = 1
			}
			ts := item.UpdatedAt
			if ts <= 0 {
				ts = now
			}
			itemKind := item.Kind
			if itemKind == "" {
				itemKind = kind
			}
			if _, err := stmt.ExecContext(ctx, nodeID, itemKind, item.Fingerprint, item.PayloadJSON, wl, ts); err != nil {
				return fmt.Errorf("upsert baseline %s/%s: %w", itemKind, item.Fingerprint, err)
			}
		}
		return nil
	})
}

// CountBaselines returns the number of baseline records for a node and optional kind.
func (s *Store) CountBaselines(ctx context.Context, nodeID, kind string) (int, error) {
	var count int
	var err error
	if kind != "" {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM baselines WHERE node_id = ? AND kind = ?`, nodeID, kind).Scan(&count)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM baselines WHERE node_id = ?`, nodeID).Scan(&count)
	}
	return count, err
}

// InsertSecurityEvent persists a security event unless an identical open event exists within dedupWindowSec.
func (s *Store) InsertSecurityEvent(ctx context.Context, ev SecurityEvent, dedupWindowSec int64) (saved SecurityEvent, deduplicated bool, err error) {
	if ev.CreatedAt <= 0 {
		ev.CreatedAt = time.Now().UTC().Unix()
	}
	if ev.Status == "" {
		ev.Status = EventStatusOpen
	}
	if dedupWindowSec < 0 {
		dedupWindowSec = 0
	}

	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if dedupWindowSec > 0 {
			cutoff := ev.CreatedAt - dedupWindowSec
			var existing SecurityEvent
			qErr := tx.QueryRowContext(ctx, `
				SELECT id, node_id, kind, severity, fingerprint, summary, raw_json, status, created_at
				FROM security_events
				WHERE node_id = ? AND kind = ? AND fingerprint = ? AND status = ? AND created_at >= ?
				ORDER BY id DESC
				LIMIT 1
			`, ev.NodeID, ev.Kind, ev.Fingerprint, EventStatusOpen, cutoff).Scan(
				&existing.ID, &existing.NodeID, &existing.Kind, &existing.Severity,
				&existing.Fingerprint, &existing.Summary, &existing.RawJSON, &existing.Status, &existing.CreatedAt,
			)
			if qErr == nil {
				saved = existing
				deduplicated = true
				return nil
			}
			if !errors.Is(qErr, sql.ErrNoRows) {
				return fmt.Errorf("dedup lookup security event: %w", qErr)
			}
		}

		res, iErr := tx.ExecContext(ctx, `
			INSERT INTO security_events (node_id, kind, severity, fingerprint, summary, raw_json, status, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		`, ev.NodeID, ev.Kind, ev.Severity, ev.Fingerprint, ev.Summary, ev.RawJSON, ev.Status, ev.CreatedAt)
		if iErr != nil {
			return fmt.Errorf("insert security event: %w", iErr)
		}
		id, _ := res.LastInsertId()
		saved = ev
		saved.ID = id
		return nil
	})
	if err != nil {
		return SecurityEvent{}, false, err
	}
	return saved, deduplicated, nil
}

// ListSecurityEvents returns recent security events newest-first joined with node remarks.
func (s *Store) ListSecurityEvents(ctx context.Context, filter SecurityEventFilter) ([]SecurityEvent, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 100 {
		limit = 50
	}

	var conds []string
	var args []any
	if nodeID := strings.TrimSpace(filter.NodeID); nodeID != "" {
		conds = append(conds, "e.node_id = ?")
		args = append(args, nodeID)
	}
	if status := strings.TrimSpace(filter.Status); status != "" && status != "all" {
		conds = append(conds, "e.status = ?")
		args = append(args, status)
	}

	query := `
		SELECT e.id, e.node_id, COALESCE(n.name, e.node_id), e.kind, e.severity,
		       e.fingerprint, e.summary, e.raw_json, e.status, e.created_at
		FROM security_events e
		LEFT JOIN nodes n ON n.id = e.node_id
	`
	if len(conds) > 0 {
		query += " WHERE " + strings.Join(conds, " AND ")
	}
	query += " ORDER BY e.created_at DESC, e.id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list security events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]SecurityEvent, 0)
	for rows.Next() {
		var ev SecurityEvent
		if err := rows.Scan(
			&ev.ID, &ev.NodeID, &ev.NodeName, &ev.Kind, &ev.Severity,
			&ev.Fingerprint, &ev.Summary, &ev.RawJSON, &ev.Status, &ev.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan security event: %w", err)
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate security events: %w", err)
	}
	return out, nil
}

// UpdateSecurityEventStatus transitions an event's status between open, ack, and muted.
func (s *Store) UpdateSecurityEventStatus(ctx context.Context, id int64, status string) (SecurityEvent, error) {
	switch status {
	case EventStatusOpen, EventStatusAck, EventStatusMuted:
	default:
		return SecurityEvent{}, fmt.Errorf("invalid security event status %q", status)
	}

	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE security_events SET status = ? WHERE id = ?`, status, id)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrEventNotFound
		}
		return nil
	})
	if err != nil {
		return SecurityEvent{}, err
	}

	var ev SecurityEvent
	err = s.db.QueryRowContext(ctx, `
		SELECT e.id, e.node_id, COALESCE(n.name, e.node_id), e.kind, e.severity,
		       e.fingerprint, e.summary, e.raw_json, e.status, e.created_at
		FROM security_events e
		LEFT JOIN nodes n ON n.id = e.node_id
		WHERE e.id = ?
	`, id).Scan(
		&ev.ID, &ev.NodeID, &ev.NodeName, &ev.Kind, &ev.Severity,
		&ev.Fingerprint, &ev.Summary, &ev.RawJSON, &ev.Status, &ev.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return SecurityEvent{}, ErrEventNotFound
	}
	return ev, err
}

// CountOpenSecurityEvents returns the total number of unacknowledged open security alerts.
func (s *Store) CountOpenSecurityEvents(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_events WHERE status = ?`, EventStatusOpen).Scan(&count)
	return count, err
}
