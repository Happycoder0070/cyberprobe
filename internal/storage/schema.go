package storage

import (
	"context"
	"database/sql"
	"fmt"
)

// schemaStatements defines all 6 core tables from DEVELOPMENT-PLAN.md.
var schemaStatements = []string{
	`CREATE TABLE IF NOT EXISTS nodes (
		id            TEXT PRIMARY KEY,
		name          TEXT NOT NULL,
		token_hash    TEXT NOT NULL UNIQUE,
		status        TEXT NOT NULL DEFAULT 'offline',
		os_arch       TEXT NOT NULL DEFAULT '',
		agent_version TEXT NOT NULL DEFAULT '',
		last_seen_at  INTEGER NOT NULL DEFAULT 0,
		created_at    INTEGER NOT NULL
	);`,

	`CREATE TABLE IF NOT EXISTS metrics_raw (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		node_id      TEXT NOT NULL,
		ts           INTEGER NOT NULL,
		cpu_pct      REAL NOT NULL,
		mem_used_mb  REAL NOT NULL,
		mem_total_mb REAL NOT NULL,
		disk_pct     REAL NOT NULL,
		load1        REAL NOT NULL,
		net_rx_bps   INTEGER NOT NULL,
		net_tx_bps   INTEGER NOT NULL,
		FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
	);`,
	`CREATE INDEX IF NOT EXISTS idx_metrics_raw_node_ts ON metrics_raw(node_id, ts);`,
	`CREATE INDEX IF NOT EXISTS idx_metrics_raw_ts ON metrics_raw(ts);`,

	`CREATE TABLE IF NOT EXISTS metrics_hourly (
		id              INTEGER PRIMARY KEY AUTOINCREMENT,
		node_id         TEXT NOT NULL,
		hour_ts         INTEGER NOT NULL,
		cpu_avg         REAL NOT NULL,
		cpu_max         REAL NOT NULL,
		mem_used_avg_mb REAL NOT NULL,
		mem_total_mb    REAL NOT NULL,
		disk_pct_avg    REAL NOT NULL,
		load1_avg       REAL NOT NULL,
		net_rx_avg_bps  INTEGER NOT NULL,
		net_tx_avg_bps  INTEGER NOT NULL,
		samples         INTEGER NOT NULL DEFAULT 0,
		UNIQUE (node_id, hour_ts),
		FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
	);`,
	`CREATE INDEX IF NOT EXISTS idx_metrics_hourly_ts ON metrics_hourly(hour_ts);`,

	`CREATE TABLE IF NOT EXISTS baselines (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		node_id      TEXT NOT NULL,
		kind         TEXT NOT NULL,
		fingerprint  TEXT NOT NULL,
		payload_json TEXT NOT NULL,
		whitelisted  INTEGER NOT NULL DEFAULT 0,
		updated_at   INTEGER NOT NULL,
		UNIQUE (node_id, kind, fingerprint),
		FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
	);`,
	`CREATE INDEX IF NOT EXISTS idx_baselines_node_kind ON baselines(node_id, kind);`,

	`CREATE TABLE IF NOT EXISTS security_events (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		node_id     TEXT NOT NULL,
		kind        TEXT NOT NULL,
		severity    TEXT NOT NULL,
		fingerprint TEXT NOT NULL,
		summary     TEXT NOT NULL,
		raw_json    TEXT NOT NULL,
		status      TEXT NOT NULL DEFAULT 'open',
		created_at  INTEGER NOT NULL,
		FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
	);`,
	`CREATE INDEX IF NOT EXISTS idx_security_events_node_created ON security_events(node_id, created_at);`,
	`CREATE INDEX IF NOT EXISTS idx_security_events_status_created ON security_events(status, created_at);`,

	`CREATE TABLE IF NOT EXISTS upgrade_jobs (
		id             TEXT PRIMARY KEY,
		node_id        TEXT NOT NULL,
		target_version TEXT NOT NULL,
		asset_url      TEXT NOT NULL,
		sha256         TEXT NOT NULL,
		signature      TEXT NOT NULL,
		state          TEXT NOT NULL,
		error_msg      TEXT NOT NULL DEFAULT '',
		updated_at     INTEGER NOT NULL,
		FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
	);`,
	`CREATE INDEX IF NOT EXISTS idx_upgrade_jobs_node_updated ON upgrade_jobs(node_id, updated_at);`,

	`CREATE TABLE IF NOT EXISTS node_traffic_monthly (
		node_id    TEXT NOT NULL,
		month      TEXT NOT NULL,
		rx_bytes   INTEGER NOT NULL DEFAULT 0,
		tx_bytes   INTEGER NOT NULL DEFAULT 0,
		updated_at INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (node_id, month),
		FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
	);`,
	`CREATE INDEX IF NOT EXISTS idx_node_traffic_monthly_month ON node_traffic_monthly(month);`,

	`CREATE TABLE IF NOT EXISTS node_traffic_state (
		node_id       TEXT PRIMARY KEY,
		last_rx_total INTEGER NOT NULL DEFAULT 0,
		last_tx_total INTEGER NOT NULL DEFAULT 0,
		last_ts       INTEGER NOT NULL DEFAULT 0,
		FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
	);`,
}

func (s *Store) initSchema(ctx context.Context) error {
	return s.withWriteTx(ctx, func(tx *sql.Tx) error {
		for _, stmt := range schemaStatements {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("exec schema statement: %w", err)
			}
		}
		return nil
	})
}
