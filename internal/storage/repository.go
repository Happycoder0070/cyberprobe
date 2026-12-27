package storage

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	NodeStatusOnline  = "online"
	NodeStatusOffline = "offline"
	NodeStatusRevoked = "revoked"
)

// ErrNodeNotFound indicates no active node matches the lookup key.
var ErrNodeNotFound = errors.New("node not found")

// Node represents a managed Debian host registered in the nodes table.
type Node struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	TokenHash    string `json:"-"`
	Status       string `json:"status"`
	OSArch       string `json:"os_arch"`
	AgentVersion string `json:"agent_version"`
	LastSeenAt   int64  `json:"last_seen_at"`
	CreatedAt    int64  `json:"created_at"`
}

// MetricRaw represents a single raw telemetry row stored in metrics_raw.
type MetricRaw struct {
	NodeID     string  `json:"node_id"`
	TS         int64   `json:"ts"`
	CPUPct     float64 `json:"cpu_pct"`
	MemUsedMB  float64 `json:"mem_used_mb"`
	MemTotalMB float64 `json:"mem_total_mb"`
	DiskPct    float64 `json:"disk_pct"`
	Load1      float64 `json:"load1"`
	NetRxBps   int64   `json:"net_rx_bps"`
	NetTxBps   int64   `json:"net_tx_bps"`
}

// MonthlyTraffic represents a node's cumulative RX/TX bytes for a calendar month (YYYY-MM).
type MonthlyTraffic struct {
	Month   string `json:"month"`
	RxBytes int64  `json:"rx_bytes"`
	TxBytes int64  `json:"tx_bytes"`
}

// NodeSummary combines a Node record with its most recent telemetry sample (if any).
type NodeSummary struct {
	Node
	LatestMetric   *MetricRaw      `json:"latest_metric,omitempty"`
	MonthlyTraffic *MonthlyTraffic `json:"monthly_traffic,omitempty"`
}

// CreateNode inserts a new node record storing only the hashed token.
func (s *Store) CreateNode(ctx context.Context, id, name, tokenHash string) (Node, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Node{}, fmt.Errorf("node name must not be empty")
	}
	now := time.Now().UTC().Unix()
	node := Node{
		ID:        id,
		Name:      name,
		TokenHash: tokenHash,
		Status:    NodeStatusOffline,
		CreatedAt: now,
	}
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(
			ctx,
			`INSERT INTO nodes (id, name, token_hash, status, os_arch, agent_version, last_seen_at, created_at)
			 VALUES (?, ?, ?, ?, '', '', 0, ?)`,
			node.ID, node.Name, node.TokenHash, node.Status, node.CreatedAt,
		)
		return err
	})
	if err != nil {
		return Node{}, fmt.Errorf("create node %q: %w", id, err)
	}
	return node, nil
}

// GetNodeByID fetches a node by ID regardless of status.
func (s *Store) GetNodeByID(ctx context.Context, nodeID string) (Node, error) {
	var n Node
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, name, token_hash, status, os_arch, agent_version, last_seen_at, created_at
		 FROM nodes
		 WHERE id = ?`,
		nodeID,
	).Scan(&n.ID, &n.Name, &n.TokenHash, &n.Status, &n.OSArch, &n.AgentVersion, &n.LastSeenAt, &n.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNodeNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("get node %q: %w", nodeID, err)
	}
	return n, nil
}

// FindActiveNodeByTokenHash looks up a non-revoked node by its SHA-256 token hash.
func (s *Store) FindActiveNodeByTokenHash(ctx context.Context, tokenHash string) (Node, error) {
	var n Node
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, name, token_hash, status, os_arch, agent_version, last_seen_at, created_at
		 FROM nodes
		 WHERE token_hash = ? AND status != ?`,
		tokenHash, NodeStatusRevoked,
	).Scan(&n.ID, &n.Name, &n.TokenHash, &n.Status, &n.OSArch, &n.AgentVersion, &n.LastSeenAt, &n.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Node{}, ErrNodeNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("find node by token hash: %w", err)
	}
	return n, nil
}

// ListNodesWithLatestMetrics returns all nodes along with their latest metrics_raw snapshot
// and current UTC calendar-month traffic totals.
func (s *Store) ListNodesWithLatestMetrics(ctx context.Context) ([]NodeSummary, error) {
	return s.ListNodesWithLatestMetricsForMonth(ctx, time.Now().UTC().Format("2006-01"))
}

// ListNodesWithLatestMetricsForMonth returns all nodes along with their latest metrics_raw snapshot
// and cumulative RX/TX traffic for the specified calendar month (YYYY-MM).
func (s *Store) ListNodesWithLatestMetricsForMonth(ctx context.Context, month string) ([]NodeSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			n.id, n.name, n.status, n.os_arch, n.agent_version, n.last_seen_at, n.created_at,
			m.ts, m.cpu_pct, m.mem_used_mb, m.mem_total_mb, m.disk_pct, m.load1, m.net_rx_bps, m.net_tx_bps,
			t.rx_bytes, t.tx_bytes
		FROM nodes n
		LEFT JOIN (
			SELECT mr.node_id, mr.ts, mr.cpu_pct, mr.mem_used_mb, mr.mem_total_mb,
			       mr.disk_pct, mr.load1, mr.net_rx_bps, mr.net_tx_bps
			FROM metrics_raw mr
			INNER JOIN (
				SELECT node_id, MAX(id) AS max_id
				FROM metrics_raw
				GROUP BY node_id
			) latest ON latest.max_id = mr.id
		) m ON m.node_id = n.id
		LEFT JOIN node_traffic_monthly t ON t.node_id = n.id AND t.month = ?
		ORDER BY n.created_at ASC, n.id ASC
	`, month)
	if err != nil {
		return nil, fmt.Errorf("list nodes with latest metrics: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]NodeSummary, 0)
	for rows.Next() {
		var item NodeSummary
		var (
			ts         sql.NullInt64
			cpuPct     sql.NullFloat64
			memUsedMB  sql.NullFloat64
			memTotalMB sql.NullFloat64
			diskPct    sql.NullFloat64
			load1      sql.NullFloat64
			netRxBps   sql.NullInt64
			netTxBps   sql.NullInt64
			monthRx    sql.NullInt64
			monthTx    sql.NullInt64
		)
		if err := rows.Scan(
			&item.ID, &item.Name, &item.Status, &item.OSArch, &item.AgentVersion, &item.LastSeenAt, &item.CreatedAt,
			&ts, &cpuPct, &memUsedMB, &memTotalMB, &diskPct, &load1, &netRxBps, &netTxBps,
			&monthRx, &monthTx,
		); err != nil {
			return nil, fmt.Errorf("scan node summary: %w", err)
		}
		if ts.Valid {
			item.LatestMetric = &MetricRaw{
				NodeID:     item.ID,
				TS:         ts.Int64,
				CPUPct:     cpuPct.Float64,
				MemUsedMB:  memUsedMB.Float64,
				MemTotalMB: memTotalMB.Float64,
				DiskPct:    diskPct.Float64,
				Load1:      load1.Float64,
				NetRxBps:   netRxBps.Int64,
				NetTxBps:   netTxBps.Int64,
			}
		}
		if month != "" {
			item.MonthlyTraffic = &MonthlyTraffic{
				Month:   month,
				RxBytes: monthRx.Int64,
				TxBytes: monthTx.Int64,
			}
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate node summaries: %w", err)
	}
	return out, nil
}

// UpdateNodeName updates a node's display remark without restarting any service.
func (s *Store) UpdateNodeName(ctx context.Context, nodeID, name string) (Node, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Node{}, fmt.Errorf("node name must not be empty")
	}
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE nodes SET name = ? WHERE id = ?`, name, nodeID)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNodeNotFound
		}
		return nil
	})
	if err != nil {
		return Node{}, err
	}
	return s.GetNodeByID(ctx, nodeID)
}

// RevokeNodeToken invalidates a node's token hash and marks the node revoked so
// neither active sessions nor future reconnects can authenticate with the old token.
func (s *Store) RevokeNodeToken(ctx context.Context, nodeID string) (Node, error) {
	sentinel := revokedTokenSentinel(nodeID)
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`UPDATE nodes SET status = ?, token_hash = ? WHERE id = ?`,
			NodeStatusRevoked, sentinel, nodeID,
		)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNodeNotFound
		}
		return nil
	})
	if err != nil {
		return Node{}, err
	}
	return s.GetNodeByID(ctx, nodeID)
}

// RotateNodeToken replaces a node's token hash with a newly issued hash and resets status to offline.
func (s *Store) RotateNodeToken(ctx context.Context, nodeID, newTokenHash string) (Node, error) {
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`UPDATE nodes SET status = ?, token_hash = ? WHERE id = ?`,
			NodeStatusOffline, newTokenHash, nodeID,
		)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNodeNotFound
		}
		return nil
	})
	if err != nil {
		return Node{}, err
	}
	return s.GetNodeByID(ctx, nodeID)
}

// DeleteNode revokes the node token first and then removes the node and its cascaded telemetry.
func (s *Store) DeleteNode(ctx context.Context, nodeID string) error {
	sentinel := revokedTokenSentinel(nodeID)
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`UPDATE nodes SET status = ?, token_hash = ? WHERE id = ?`,
			NodeStatusRevoked, sentinel, nodeID,
		)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrNodeNotFound
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, nodeID)
		return err
	})
}

func revokedTokenSentinel(nodeID string) string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "revoked:" + nodeID + ":" + hex.EncodeToString(buf)
}

// UpdateNodeHello updates a node's runtime metadata and marks it online.
func (s *Store) UpdateNodeHello(ctx context.Context, nodeID, osArch, agentVersion string, seenAt int64) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(
			ctx,
			`UPDATE nodes
			 SET status = ?, os_arch = ?, agent_version = ?, last_seen_at = ?
			 WHERE id = ? AND status != ?`,
			NodeStatusOnline, osArch, agentVersion, seenAt, nodeID, NodeStatusRevoked,
		)
		return err
	})
}

// UpdateNodeHeartbeat updates a node's last_seen_at timestamp and marks it online.
func (s *Store) UpdateNodeHeartbeat(ctx context.Context, nodeID string, seenAt int64) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(
			ctx,
			`UPDATE nodes
			 SET status = ?, last_seen_at = ?
			 WHERE id = ? AND status != ?`,
			NodeStatusOnline, seenAt, nodeID, NodeStatusRevoked,
		)
		return err
	})
}

// MarkNodeOffline sets a non-revoked node's status to offline.
func (s *Store) MarkNodeOffline(ctx context.Context, nodeID string) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(
			ctx,
			`UPDATE nodes
			 SET status = ?
			 WHERE id = ? AND status != ?`,
			NodeStatusOffline, nodeID, NodeStatusRevoked,
		)
		return err
	})
}

// MarkStaleNodesOffline marks online nodes whose last_seen_at is older than cutoffTS as offline.
func (s *Store) MarkStaleNodesOffline(ctx context.Context, cutoffTS int64) (int64, error) {
	var affected int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(
			ctx,
			`UPDATE nodes
			 SET status = ?
			 WHERE status = ? AND last_seen_at > 0 AND last_seen_at < ?`,
			NodeStatusOffline, NodeStatusOnline, cutoffTS,
		)
		if err != nil {
			return err
		}
		affected, err = res.RowsAffected()
		return err
	})
	return affected, err
}

func clampUint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// InsertMetricRaw persists a raw metric sample and refreshes the node's last_seen_at timestamp.
func (s *Store) InsertMetricRaw(ctx context.Context, m MetricRaw) error {
	_, err := s.InsertMetricRawWithTraffic(ctx, m, "", 0, 0)
	return err
}

// InsertMetricRawWithTraffic persists a raw metric sample, updates node liveness, and
// atomically accumulates monthly RX/TX traffic deltas inside a single SQLite write transaction.
// When rxTotal == 0 && txTotal == 0 (legacy agents), traffic state is left untouched and the
// existing monthly totals (or 0/0) are returned.
func (s *Store) InsertMetricRawWithTraffic(ctx context.Context, m MetricRaw, month string, rxTotal, txTotal uint64) (*MonthlyTraffic, error) {
	var result *MonthlyTraffic
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO metrics_raw (
				node_id, ts, cpu_pct, mem_used_mb, mem_total_mb, disk_pct, load1, net_rx_bps, net_tx_bps
			 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			m.NodeID, m.TS, m.CPUPct, m.MemUsedMB, m.MemTotalMB, m.DiskPct, m.Load1, m.NetRxBps, m.NetTxBps,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(
			ctx,
			`UPDATE nodes
			 SET status = ?, last_seen_at = ?
			 WHERE id = ? AND status != ?`,
			NodeStatusOnline, m.TS, m.NodeID, NodeStatusRevoked,
		); err != nil {
			return err
		}

		if month == "" {
			return nil
		}

		queryMonth := func() (*MonthlyTraffic, error) {
			var rx, txBytes int64
			err := tx.QueryRowContext(
				ctx,
				`SELECT rx_bytes, tx_bytes FROM node_traffic_monthly WHERE node_id = ? AND month = ?`,
				m.NodeID, month,
			).Scan(&rx, &txBytes)
			if errors.Is(err, sql.ErrNoRows) {
				return &MonthlyTraffic{Month: month, RxBytes: 0, TxBytes: 0}, nil
			}
			if err != nil {
				return nil, err
			}
			return &MonthlyTraffic{Month: month, RxBytes: rx, TxBytes: txBytes}, nil
		}

		// Legacy agent compatibility: skip counter updates when both cumulative totals are zero.
		if rxTotal == 0 && txTotal == 0 {
			mt, err := queryMonth()
			if err != nil {
				return err
			}
			result = mt
			return nil
		}

		currRx := clampUint64ToInt64(rxTotal)
		currTx := clampUint64ToInt64(txTotal)

		var lastRx, lastTx int64
		stateErr := tx.QueryRowContext(
			ctx,
			`SELECT last_rx_total, last_tx_total FROM node_traffic_state WHERE node_id = ?`,
			m.NodeID,
		).Scan(&lastRx, &lastTx)

		switch {
		case errors.Is(stateErr, sql.ErrNoRows):
			// First baseline: seed state without counting pre-existing uptime traffic.
			if _, err := tx.ExecContext(
				ctx,
				`INSERT INTO node_traffic_state (node_id, last_rx_total, last_tx_total, last_ts)
				 VALUES (?, ?, ?, ?)`,
				m.NodeID, currRx, currTx, m.TS,
			); err != nil {
				return err
			}
			if _, err := tx.ExecContext(
				ctx,
				`INSERT INTO node_traffic_monthly (node_id, month, rx_bytes, tx_bytes, updated_at)
				 VALUES (?, ?, 0, 0, ?)
				 ON CONFLICT(node_id, month) DO NOTHING`,
				m.NodeID, month, m.TS,
			); err != nil {
				return err
			}

		case stateErr != nil:
			return stateErr

		default:
			deltaRx := currRx
			if currRx >= lastRx {
				deltaRx = currRx - lastRx
			}
			deltaTx := currTx
			if currTx >= lastTx {
				deltaTx = currTx - lastTx
			}

			if _, err := tx.ExecContext(
				ctx,
				`UPDATE node_traffic_state
				 SET last_rx_total = ?, last_tx_total = ?, last_ts = ?
				 WHERE node_id = ?`,
				currRx, currTx, m.TS, m.NodeID,
			); err != nil {
				return err
			}
			if _, err := tx.ExecContext(
				ctx,
				`INSERT INTO node_traffic_monthly (node_id, month, rx_bytes, tx_bytes, updated_at)
				 VALUES (?, ?, ?, ?, ?)
				 ON CONFLICT(node_id, month) DO UPDATE SET
				     rx_bytes = node_traffic_monthly.rx_bytes + excluded.rx_bytes,
				     tx_bytes = node_traffic_monthly.tx_bytes + excluded.tx_bytes,
				     updated_at = excluded.updated_at`,
				m.NodeID, month, deltaRx, deltaTx, m.TS,
			); err != nil {
				return err
			}
		}

		mt, err := queryMonth()
		if err != nil {
			return err
		}
		result = mt
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// ListNodeMetricsRaw returns up to limit recent samples for a node in chronological order.
func (s *Store) ListNodeMetricsRaw(ctx context.Context, nodeID string, sinceTS int64, limit int) ([]MetricRaw, error) {
	if limit <= 0 || limit > 360 {
		limit = 120
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT node_id, ts, cpu_pct, mem_used_mb, mem_total_mb, disk_pct, load1, net_rx_bps, net_tx_bps
		FROM (
			SELECT node_id, ts, cpu_pct, mem_used_mb, mem_total_mb, disk_pct, load1, net_rx_bps, net_tx_bps
			FROM metrics_raw
			WHERE node_id = ? AND ts >= ?
			ORDER BY ts DESC, id DESC
			LIMIT ?
		) sub
		ORDER BY ts ASC
	`, nodeID, sinceTS, limit)
	if err != nil {
		return nil, fmt.Errorf("list node raw metrics: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]MetricRaw, 0, limit)
	for rows.Next() {
		var m MetricRaw
		if err := rows.Scan(
			&m.NodeID, &m.TS, &m.CPUPct, &m.MemUsedMB, &m.MemTotalMB,
			&m.DiskPct, &m.Load1, &m.NetRxBps, &m.NetTxBps,
		); err != nil {
			return nil, fmt.Errorf("scan raw metric: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate raw metrics: %w", err)
	}
	return out, nil
}

// AggregateMetricsHourly rolls up completed hours from metrics_raw into metrics_hourly.
func (s *Store) AggregateMetricsHourly(ctx context.Context, beforeHourTS int64) (int64, error) {
	var affected int64
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			INSERT INTO metrics_hourly (
				node_id, hour_ts, cpu_avg, cpu_max, mem_used_avg_mb, mem_total_mb,
				disk_pct_avg, load1_avg, net_rx_avg_bps, net_tx_avg_bps, samples
			)
			SELECT
				node_id,
				(ts / 3600) * 3600 AS hour_ts,
				AVG(cpu_pct),
				MAX(cpu_pct),
				AVG(mem_used_mb),
				MAX(mem_total_mb),
				AVG(disk_pct),
				AVG(load1),
				CAST(AVG(net_rx_bps) AS INTEGER),
				CAST(AVG(net_tx_bps) AS INTEGER),
				COUNT(*)
			FROM metrics_raw
			WHERE ts < ?
			GROUP BY node_id, hour_ts
			ON CONFLICT(node_id, hour_ts) DO UPDATE SET
				cpu_avg = excluded.cpu_avg,
				cpu_max = excluded.cpu_max,
				mem_used_avg_mb = excluded.mem_used_avg_mb,
				mem_total_mb = excluded.mem_total_mb,
				disk_pct_avg = excluded.disk_pct_avg,
				load1_avg = excluded.load1_avg,
				net_rx_avg_bps = excluded.net_rx_avg_bps,
				net_tx_avg_bps = excluded.net_tx_avg_bps,
				samples = excluded.samples
		`, beforeHourTS)
		if err != nil {
			return err
		}
		affected, err = res.RowsAffected()
		return err
	})
	return affected, err
}

// CleanupExpiredMetrics deletes raw metrics older than rawCutoffTS and hourly metrics older than hourlyCutoffTS.
func (s *Store) CleanupExpiredMetrics(ctx context.Context, rawCutoffTS, hourlyCutoffTS int64) (rawDeleted, hourlyDeleted int64, err error) {
	err = s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM metrics_raw WHERE ts < ?`, rawCutoffTS)
		if err != nil {
			return err
		}
		rawDeleted, err = res.RowsAffected()
		if err != nil {
			return err
		}
		res, err = tx.ExecContext(ctx, `DELETE FROM metrics_hourly WHERE hour_ts < ?`, hourlyCutoffTS)
		if err != nil {
			return err
		}
		hourlyDeleted, err = res.RowsAffected()
		return err
	})
	return rawDeleted, hourlyDeleted, err
}
