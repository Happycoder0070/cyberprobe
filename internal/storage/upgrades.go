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
	UpgradeStatePending     = "pending"
	UpgradeStateDispatched  = "dispatched"
	UpgradeStateDownloading = "downloading"
	UpgradeStateVerifying   = "verifying"
	UpgradeStateApplying    = "applying"
	UpgradeStateSucceeded   = "succeeded"
	UpgradeStateFailed      = "failed"
	UpgradeStateRolledBack  = "rolled_back"
)

// ErrUpgradeJobNotFound indicates no upgrade job matches the given ID.
var ErrUpgradeJobNotFound = errors.New("upgrade job not found")

// UpgradeJob represents a row in the upgrade_jobs table joined with node remark.
type UpgradeJob struct {
	ID            string `json:"id"`
	NodeID        string `json:"node_id"`
	NodeName      string `json:"node_name,omitempty"`
	TargetVersion string `json:"target_version"`
	AssetURL      string `json:"asset_url"`
	SHA256        string `json:"sha256"`
	Signature     string `json:"signature"`
	State         string `json:"state"`
	ErrorMsg      string `json:"error_msg"`
	UpdatedAt     int64  `json:"updated_at"`
}

// CreateUpgradeJob inserts a new upgrade job record.
func (s *Store) CreateUpgradeJob(ctx context.Context, job UpgradeJob) (UpgradeJob, error) {
	if job.UpdatedAt <= 0 {
		job.UpdatedAt = time.Now().UTC().Unix()
	}
	if job.State == "" {
		job.State = UpgradeStatePending
	}
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO upgrade_jobs (id, node_id, target_version, asset_url, sha256, signature, state, error_msg, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, job.ID, job.NodeID, job.TargetVersion, job.AssetURL, job.SHA256, job.Signature, job.State, job.ErrorMsg, job.UpdatedAt)
		return err
	})
	if err != nil {
		return UpgradeJob{}, fmt.Errorf("create upgrade job %q: %w", job.ID, err)
	}
	return s.GetUpgradeJob(ctx, job.ID)
}

// UpdateUpgradeJobState updates a job's state and error message and returns the refreshed row.
func (s *Store) UpdateUpgradeJobState(ctx context.Context, jobID, state, errorMsg string) (UpgradeJob, error) {
	now := time.Now().UTC().Unix()
	err := s.withWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `
			UPDATE upgrade_jobs
			SET state = ?, error_msg = ?, updated_at = ?
			WHERE id = ?
		`, state, errorMsg, now, jobID)
		if err != nil {
			return err
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return ErrUpgradeJobNotFound
		}
		return nil
	})
	if err != nil {
		return UpgradeJob{}, err
	}
	return s.GetUpgradeJob(ctx, jobID)
}

// GetUpgradeJob fetches a single upgrade job joined with node name.
func (s *Store) GetUpgradeJob(ctx context.Context, jobID string) (UpgradeJob, error) {
	var j UpgradeJob
	err := s.db.QueryRowContext(ctx, `
		SELECT u.id, u.node_id, COALESCE(n.name, u.node_id), u.target_version, u.asset_url,
		       u.sha256, u.signature, u.state, u.error_msg, u.updated_at
		FROM upgrade_jobs u
		LEFT JOIN nodes n ON n.id = u.node_id
		WHERE u.id = ?
	`, jobID).Scan(
		&j.ID, &j.NodeID, &j.NodeName, &j.TargetVersion, &j.AssetURL,
		&j.SHA256, &j.Signature, &j.State, &j.ErrorMsg, &j.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return UpgradeJob{}, ErrUpgradeJobNotFound
	}
	if err != nil {
		return UpgradeJob{}, fmt.Errorf("get upgrade job %q: %w", jobID, err)
	}
	return j, nil
}

// ListUpgradeJobs returns recent upgrade jobs newest-first.
func (s *Store) ListUpgradeJobs(ctx context.Context, nodeID string, limit int) ([]UpgradeJob, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	nodeID = strings.TrimSpace(nodeID)
	var rows *sql.Rows
	var err error
	if nodeID != "" {
		rows, err = s.db.QueryContext(ctx, `
			SELECT u.id, u.node_id, COALESCE(n.name, u.node_id), u.target_version, u.asset_url,
			       u.sha256, u.signature, u.state, u.error_msg, u.updated_at
			FROM upgrade_jobs u
			LEFT JOIN nodes n ON n.id = u.node_id
			WHERE u.node_id = ?
			ORDER BY u.updated_at DESC, u.rowid DESC
			LIMIT ?
		`, nodeID, limit)
	} else {
		rows, err = s.db.QueryContext(ctx, `
			SELECT u.id, u.node_id, COALESCE(n.name, u.node_id), u.target_version, u.asset_url,
			       u.sha256, u.signature, u.state, u.error_msg, u.updated_at
			FROM upgrade_jobs u
			LEFT JOIN nodes n ON n.id = u.node_id
			ORDER BY u.updated_at DESC, u.rowid DESC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list upgrade jobs: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]UpgradeJob, 0)
	for rows.Next() {
		var j UpgradeJob
		if err := rows.Scan(
			&j.ID, &j.NodeID, &j.NodeName, &j.TargetVersion, &j.AssetURL,
			&j.SHA256, &j.Signature, &j.State, &j.ErrorMsg, &j.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan upgrade job: %w", err)
		}
		out = append(out, j)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate upgrade jobs: %w", err)
	}
	return out, nil
}
