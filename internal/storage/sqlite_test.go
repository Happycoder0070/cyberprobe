package storage

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenWALPragmasAndSchema(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cyberprobe-test.db")

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	var journalMode string
	if err := store.DB().QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("expected journal_mode=wal, got %q", journalMode)
	}

	var busyTimeout int
	if err := store.DB().QueryRowContext(ctx, "PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("expected busy_timeout=5000, got %d", busyTimeout)
	}

	var synchronous int
	if err := store.DB().QueryRowContext(ctx, "PRAGMA synchronous;").Scan(&synchronous); err != nil {
		t.Fatalf("query synchronous: %v", err)
	}
	// SQLite NORMAL synchronous mode maps to 1.
	if synchronous != 1 {
		t.Fatalf("expected synchronous=NORMAL (1), got %d", synchronous)
	}

	expectedTables := []string{
		"nodes",
		"metrics_raw",
		"metrics_hourly",
		"baselines",
		"security_events",
		"upgrade_jobs",
		"node_traffic_monthly",
		"node_traffic_state",
	}
	for _, tbl := range expectedTables {
		var name string
		err := store.DB().QueryRowContext(
			ctx,
			`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`,
			tbl,
		).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %q to exist: %v", tbl, err)
		}
	}
}

func TestNodeMetricsAndTTLCleanup(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cyberprobe-metrics.db")

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	tokenHash := strings.Repeat("0123456789abcdef", 4)
	node, err := store.CreateNode(ctx, "node-test-01", "edge-demo", tokenHash)
	if err != nil {
		t.Fatalf("CreateNode failed: %v", err)
	}

	found, err := store.FindActiveNodeByTokenHash(ctx, tokenHash)
	if err != nil {
		t.Fatalf("FindActiveNodeByTokenHash failed: %v", err)
	}
	if found.ID != node.ID {
		t.Fatalf("expected node id %q, got %q", node.ID, found.ID)
	}

	now := time.Now().UTC().Unix()
	if err := store.UpdateNodeHello(ctx, node.ID, "linux/amd64", "0.1.0-dev", now); err != nil {
		t.Fatalf("UpdateNodeHello failed: %v", err)
	}

	oldTS := now - int64((8 * 24 * time.Hour).Seconds())
	if err := store.InsertMetricRaw(ctx, MetricRaw{
		NodeID:     node.ID,
		TS:         oldTS,
		CPUPct:     12.5,
		MemUsedMB:  256,
		MemTotalMB: 1024,
		DiskPct:    35.2,
		Load1:      0.15,
		NetRxBps:   1024,
		NetTxBps:   2048,
	}); err != nil {
		t.Fatalf("InsertMetricRaw(old) failed: %v", err)
	}
	if err := store.InsertMetricRaw(ctx, MetricRaw{
		NodeID:     node.ID,
		TS:         now,
		CPUPct:     22.5,
		MemUsedMB:  300,
		MemTotalMB: 1024,
		DiskPct:    35.3,
		Load1:      0.20,
		NetRxBps:   4096,
		NetTxBps:   8192,
	}); err != nil {
		t.Fatalf("InsertMetricRaw(now) failed: %v", err)
	}

	rawCutoff := now - int64((7 * 24 * time.Hour).Seconds())
	hourlyCutoff := now - int64((90 * 24 * time.Hour).Seconds())
	rawDeleted, _, err := store.CleanupExpiredMetrics(ctx, rawCutoff, hourlyCutoff)
	if err != nil {
		t.Fatalf("CleanupExpiredMetrics failed: %v", err)
	}
	if rawDeleted != 1 {
		t.Fatalf("expected 1 expired raw metric deleted, got %d", rawDeleted)
	}

	var remaining int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM metrics_raw WHERE node_id = ?`, node.ID).Scan(&remaining); err != nil {
		t.Fatalf("count metrics_raw: %v", err)
	}
	if remaining != 1 {
		t.Fatalf("expected 1 remaining raw metric, got %d", remaining)
	}
}

func TestNodeCRUDRevokeRotateAndHourlyAggregation(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cyberprobe-crud.db")

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	const hash1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const hash2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	node, err := store.CreateNode(ctx, "node-crud-1", "edge-tokyo", hash1)
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	// Rename remark.
	renamed, err := store.UpdateNodeName(ctx, node.ID, "edge-tokyo-01")
	if err != nil || renamed.Name != "edge-tokyo-01" {
		t.Fatalf("UpdateNodeName failed: node=%+v err=%v", renamed, err)
	}

	// Insert two metrics in a completed hour and verify listing + hourly aggregation.
	completedHour := ((time.Now().UTC().Unix() / 3600) - 2) * 3600
	for i, cpu := range []float64{20.0, 40.0} {
		if err := store.InsertMetricRaw(ctx, MetricRaw{
			NodeID:     node.ID,
			TS:         completedHour + int64(i*60),
			CPUPct:     cpu,
			MemUsedMB:  200,
			MemTotalMB: 1024,
			DiskPct:    30,
			Load1:      0.5,
			NetRxBps:   1000,
			NetTxBps:   2000,
		}); err != nil {
			t.Fatalf("InsertMetricRaw(%d): %v", i, err)
		}
	}

	summaries, err := store.ListNodesWithLatestMetrics(ctx)
	if err != nil || len(summaries) != 1 || summaries[0].LatestMetric == nil || summaries[0].LatestMetric.CPUPct != 40.0 {
		t.Fatalf("unexpected ListNodesWithLatestMetrics result: %+v err=%v", summaries, err)
	}

	series, err := store.ListNodeMetricsRaw(ctx, node.ID, completedHour-60, 10)
	if err != nil || len(series) != 2 || series[0].CPUPct != 20.0 || series[1].CPUPct != 40.0 {
		t.Fatalf("unexpected ListNodeMetricsRaw result: %+v err=%v", series, err)
	}

	currentHour := (time.Now().UTC().Unix() / 3600) * 3600
	if _, err := store.AggregateMetricsHourly(ctx, currentHour); err != nil {
		t.Fatalf("AggregateMetricsHourly: %v", err)
	}
	var cpuAvg, cpuMax float64
	var samples int
	if err := store.DB().QueryRowContext(
		ctx,
		`SELECT cpu_avg, cpu_max, samples FROM metrics_hourly WHERE node_id = ? AND hour_ts = ?`,
		node.ID, completedHour,
	).Scan(&cpuAvg, &cpuMax, &samples); err != nil {
		t.Fatalf("query metrics_hourly: %v", err)
	}
	if cpuAvg != 30.0 || cpuMax != 40.0 || samples != 2 {
		t.Fatalf("unexpected hourly rollup: avg=%.1f max=%.1f samples=%d", cpuAvg, cpuMax, samples)
	}

	// Revoke token: old hash must immediately stop authenticating.
	revoked, err := store.RevokeNodeToken(ctx, node.ID)
	if err != nil || revoked.Status != NodeStatusRevoked {
		t.Fatalf("RevokeNodeToken failed: node=%+v err=%v", revoked, err)
	}
	if _, err := store.FindActiveNodeByTokenHash(ctx, hash1); err != ErrNodeNotFound {
		t.Fatalf("expected ErrNodeNotFound after revoke, got %v", err)
	}

	// Rotate token: new hash authenticates, old hash remains invalid.
	rotated, err := store.RotateNodeToken(ctx, node.ID, hash2)
	if err != nil || rotated.Status != NodeStatusOffline {
		t.Fatalf("RotateNodeToken failed: node=%+v err=%v", rotated, err)
	}
	if _, err := store.FindActiveNodeByTokenHash(ctx, hash2); err != nil {
		t.Fatalf("expected new rotated token hash to authenticate: %v", err)
	}

	// Delete node: revokes and cascades metrics.
	if err := store.DeleteNode(ctx, node.ID); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	if _, err := store.GetNodeByID(ctx, node.ID); err != ErrNodeNotFound {
		t.Fatalf("expected ErrNodeNotFound after delete, got %v", err)
	}
	var rawLeft int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM metrics_raw WHERE node_id = ?`, node.ID).Scan(&rawLeft); err != nil {
		t.Fatalf("count metrics_raw after delete: %v", err)
	}
	if rawLeft != 0 {
		t.Fatalf("expected cascaded delete of metrics_raw, got %d remaining", rawLeft)
	}
}

func TestBaselinesAndSecurityEventsDedup(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cyberprobe-sec.db")

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	const hash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	node, err := store.CreateNode(ctx, "node-sec-1", "edge-frankfurt", hash)
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	now := time.Now().UTC().Unix()
	if err := store.UpsertBaselines(ctx, node.ID, "ssh_key", []BaselineRecord{
		{NodeID: node.ID, Kind: "ssh_key", Fingerprint: "SHA256:DemoFP1", PayloadJSON: `{"path":"/root/.ssh/authorized_keys"}`, UpdatedAt: now},
	}); err != nil {
		t.Fatalf("UpsertBaselines: %v", err)
	}
	// Repeat upsert updates existing row rather than duplicating.
	if err := store.UpsertBaselines(ctx, node.ID, "ssh_key", []BaselineRecord{
		{NodeID: node.ID, Kind: "ssh_key", Fingerprint: "SHA256:DemoFP1", PayloadJSON: `{"path":"/root/.ssh/authorized_keys","comment":"updated"}`, UpdatedAt: now + 5},
	}); err != nil {
		t.Fatalf("UpsertBaselines repeat: %v", err)
	}
	blCount, err := store.CountBaselines(ctx, node.ID, "ssh_key")
	if err != nil || blCount != 1 {
		t.Fatalf("expected 1 baseline row, got %d err=%v", blCount, err)
	}

	// Insert event, then duplicate within 300s window.
	ev1, dedup1, err := store.InsertSecurityEvent(ctx, SecurityEvent{
		NodeID:      node.ID,
		Kind:        "root_login",
		Severity:    "critical",
		Fingerprint: "root_login:203.0.113.77",
		Summary:     "Root login from 203.0.113.77",
		RawJSON:     `{"ip":"203.0.113.77"}`,
		CreatedAt:   now,
	}, 300)
	if err != nil || dedup1 || ev1.ID == 0 {
		t.Fatalf("unexpected first insert: ev=%+v dedup=%v err=%v", ev1, dedup1, err)
	}

	evDup, dedup2, err := store.InsertSecurityEvent(ctx, SecurityEvent{
		NodeID:      node.ID,
		Kind:        "root_login",
		Severity:    "critical",
		Fingerprint: "root_login:203.0.113.77",
		Summary:     "Root login from 203.0.113.77",
		RawJSON:     `{"ip":"203.0.113.77"}`,
		CreatedAt:   now + 30,
	}, 300)
	if err != nil || !dedup2 || evDup.ID != ev1.ID {
		t.Fatalf("expected dedup hit for ev %d, got ev=%+v dedup=%v err=%v", ev1.ID, evDup, dedup2, err)
	}

	openCnt, err := store.CountOpenSecurityEvents(ctx)
	if err != nil || openCnt != 1 {
		t.Fatalf("expected 1 open event, got %d err=%v", openCnt, err)
	}

	events, err := store.ListSecurityEvents(ctx, SecurityEventFilter{Status: EventStatusOpen, Limit: 20})
	if err != nil || len(events) != 1 || events[0].NodeName != "edge-frankfurt" {
		t.Fatalf("unexpected ListSecurityEvents: %+v err=%v", events, err)
	}

	updated, err := store.UpdateSecurityEventStatus(ctx, ev1.ID, EventStatusAck)
	if err != nil || updated.Status != EventStatusAck {
		t.Fatalf("UpdateSecurityEventStatus failed: ev=%+v err=%v", updated, err)
	}
	openCnt, err = store.CountOpenSecurityEvents(ctx)
	if err != nil || openCnt != 0 {
		t.Fatalf("expected 0 open events after ack, got %d err=%v", openCnt, err)
	}
}

func TestUpgradeJobsLifecycle(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cyberprobe-upg.db")

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	const hash = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	node, err := store.CreateNode(ctx, "node-upg-1", "edge-london", hash)
	if err != nil {
		t.Fatalf("CreateNode: %v", err)
	}

	job, err := store.CreateUpgradeJob(ctx, UpgradeJob{
		ID:            "upg-0001",
		NodeID:        node.ID,
		TargetVersion: "0.5.0",
		AssetURL:      "https://example.com/cyberprobe-agent-linux-amd64",
		SHA256:        strings.Repeat("a", 64),
		Signature:     "dGVzdHNpZw==",
		State:         UpgradeStatePending,
	})
	if err != nil || job.NodeName != "edge-london" || job.State != UpgradeStatePending {
		t.Fatalf("unexpected CreateUpgradeJob result: job=%+v err=%v", job, err)
	}

	updated, err := store.UpdateUpgradeJobState(ctx, job.ID, UpgradeStateRolledBack, "restart failed; rolled back")
	if err != nil || updated.State != UpgradeStateRolledBack || !strings.Contains(updated.ErrorMsg, "rolled back") {
		t.Fatalf("unexpected UpdateUpgradeJobState result: job=%+v err=%v", updated, err)
	}

	list, err := store.ListUpgradeJobs(ctx, "", 10)
	if err != nil || len(list) != 1 || list[0].ID != job.ID {
		t.Fatalf("unexpected ListUpgradeJobs result: %+v err=%v", list, err)
	}
}

func TestMonthlyTrafficAccounting(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "cyberprobe-traffic.db")

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	hash1 := strings.Repeat("1", 64)
	hash2 := strings.Repeat("2", 64)
	node1, err := store.CreateNode(ctx, "node-trf-1", "edge-traffic-01", hash1)
	if err != nil {
		t.Fatalf("CreateNode(1): %v", err)
	}
	node2, err := store.CreateNode(ctx, "node-trf-2", "edge-legacy-02", hash2)
	if err != nil {
		t.Fatalf("CreateNode(2): %v", err)
	}

	baseTS := time.Date(2026, 3, 30, 12, 0, 0, 0, time.UTC).Unix()
	makeMetric := func(nodeID string, ts int64) MetricRaw {
		return MetricRaw{
			NodeID: nodeID, TS: ts, CPUPct: 10, MemUsedMB: 128, MemTotalMB: 512,
			DiskPct: 20, Load1: 0.1, NetRxBps: 100, NetTxBps: 200,
		}
	}

	// 1. First baseline seeds counters without attributing pre-existing uptime traffic.
	mt, err := store.InsertMetricRawWithTraffic(ctx, makeMetric(node1.ID, baseTS), "2026-03", 10_000, 20_000)
	if err != nil {
		t.Fatalf("baseline insert failed: %v", err)
	}
	if mt == nil || mt.Month != "2026-03" || mt.RxBytes != 0 || mt.TxBytes != 0 {
		t.Fatalf("expected 0/0 on baseline seed, got %+v", mt)
	}

	// 2. Monotonic increase accumulates exact deltas.
	mt, err = store.InsertMetricRawWithTraffic(ctx, makeMetric(node1.ID, baseTS+10), "2026-03", 12_500, 24_000)
	if err != nil {
		t.Fatalf("monotonic insert failed: %v", err)
	}
	if mt.RxBytes != 2_500 || mt.TxBytes != 4_000 {
		t.Fatalf("expected rx=2500 tx=4000, got %+v", mt)
	}

	// 3. Legacy agent (0/0) skips state update and returns existing month totals (or 0/0 if none).
	mtLegacy, err := store.InsertMetricRawWithTraffic(ctx, makeMetric(node1.ID, baseTS+15), "2026-03", 0, 0)
	if err != nil {
		t.Fatalf("legacy insert on node1 failed: %v", err)
	}
	if mtLegacy.RxBytes != 2_500 || mtLegacy.TxBytes != 4_000 {
		t.Fatalf("expected legacy report to preserve rx=2500 tx=4000, got %+v", mtLegacy)
	}
	mtNode2, err := store.InsertMetricRawWithTraffic(ctx, makeMetric(node2.ID, baseTS+15), "2026-03", 0, 0)
	if err != nil {
		t.Fatalf("legacy insert on node2 failed: %v", err)
	}
	if mtNode2.RxBytes != 0 || mtNode2.TxBytes != 0 {
		t.Fatalf("expected legacy node2 to return 0/0, got %+v", mtNode2)
	}

	// 4. VPS reboot / counter reset adds curr directly when curr < last.
	mt, err = store.InsertMetricRawWithTraffic(ctx, makeMetric(node1.ID, baseTS+20), "2026-03", 700, 900)
	if err != nil {
		t.Fatalf("reboot reset insert failed: %v", err)
	}
	if mt.RxBytes != 3_200 || mt.TxBytes != 4_900 {
		t.Fatalf("expected rx=3200 tx=4900 after reboot reset, got %+v", mt)
	}

	// 5. Natural month rollover attributes next delta to 2026-04 while keeping 2026-03 intact.
	nextMonthTS := time.Date(2026, 4, 1, 0, 0, 10, 0, time.UTC).Unix()
	mtApr, err := store.InsertMetricRawWithTraffic(ctx, makeMetric(node1.ID, nextMonthTS), "2026-04", 1_700, 2_400)
	if err != nil {
		t.Fatalf("month rollover insert failed: %v", err)
	}
	if mtApr.Month != "2026-04" || mtApr.RxBytes != 1_000 || mtApr.TxBytes != 1_500 {
		t.Fatalf("expected 2026-04 rx=1000 tx=1500, got %+v", mtApr)
	}

	// Mark node1 offline and confirm ListNodesWithLatestMetricsForMonth still returns its totals.
	if err := store.MarkNodeOffline(ctx, node1.ID); err != nil {
		t.Fatalf("MarkNodeOffline: %v", err)
	}
	marList, err := store.ListNodesWithLatestMetricsForMonth(ctx, "2026-03")
	if err != nil || len(marList) != 2 {
		t.Fatalf("ListNodesWithLatestMetricsForMonth(2026-03): len=%d err=%v", len(marList), err)
	}
	if marList[0].Status != NodeStatusOffline || marList[0].MonthlyTraffic == nil || marList[0].MonthlyTraffic.RxBytes != 3_200 || marList[0].MonthlyTraffic.TxBytes != 4_900 {
		t.Fatalf("unexpected 2026-03 offline node summary: %+v", marList[0])
	}
	if marList[1].MonthlyTraffic == nil || marList[1].MonthlyTraffic.RxBytes != 0 || marList[1].MonthlyTraffic.TxBytes != 0 {
		t.Fatalf("unexpected 2026-03 legacy node summary: %+v", marList[1])
	}

	aprList, err := store.ListNodesWithLatestMetricsForMonth(ctx, "2026-04")
	if err != nil || len(aprList) != 2 {
		t.Fatalf("ListNodesWithLatestMetricsForMonth(2026-04): len=%d err=%v", len(aprList), err)
	}
	if aprList[0].MonthlyTraffic == nil || aprList[0].MonthlyTraffic.RxBytes != 1_000 || aprList[0].MonthlyTraffic.TxBytes != 1_500 {
		t.Fatalf("unexpected 2026-04 node1 summary: %+v", aprList[0])
	}

	// 6. Deleting node cascades cleanup to both traffic tables.
	if err := store.DeleteNode(ctx, node1.ID); err != nil {
		t.Fatalf("DeleteNode: %v", err)
	}
	var monthlyLeft, stateLeft int
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM node_traffic_monthly WHERE node_id = ?`, node1.ID).Scan(&monthlyLeft); err != nil {
		t.Fatalf("count node_traffic_monthly: %v", err)
	}
	if err := store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM node_traffic_state WHERE node_id = ?`, node1.ID).Scan(&stateLeft); err != nil {
		t.Fatalf("count node_traffic_state: %v", err)
	}
	if monthlyLeft != 0 || stateLeft != 0 {
		t.Fatalf("expected cascaded delete for traffic tables, got monthly=%d state=%d", monthlyLeft, stateLeft)
	}
}
