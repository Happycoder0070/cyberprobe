package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	StateDownloading = "downloading"
	StateVerifying   = "verifying"
	StateApplying    = "applying"
	StateSucceeded   = "succeeded"
	StateFailed      = "failed"
	StateRolledBack  = "rolled_back"

	defaultServiceName        = "cyberprobe-agent"
	defaultHealthCheckTimeout = 15 * time.Second
	defaultMaxDownloadBytes   = 64 * 1024 * 1024
)

// Request describes a signed release upgrade instruction received from the control plane.
type Request struct {
	JobID         string
	TargetVersion string
	AssetURL      string
	MirrorURLs    []string
	SHA256        string
	Signature     string
}

// Result reports the terminal state and any human-readable failure or rollback reason.
type Result struct {
	State    string
	ErrorMsg string
}

// Options configures the self-updater runtime behavior and test hooks.
type Options struct {
	BinaryPath         string
	PublicKeyBase64    string
	ServiceName        string
	HealthCheckTimeout time.Duration
	MaxDownloadBytes   int64
	HTTPClient         *http.Client
	RestartFunc        func(ctx context.Context, serviceName string) error
	HealthCheckFunc    func(ctx context.Context, binaryPath, targetVersion string) error
	ReportFunc         func(state, errMsg string)
}

// PendingMarker records an in-flight upgrade across a systemd restart so the restarted
// agent can report "succeeded" and clean up the backup binary.
type PendingMarker struct {
	JobID         string `json:"job_id"`
	TargetVersion string `json:"target_version"`
	BackupPath    string `json:"backup_path"`
}

func pendingMarkerPath(binaryPath string) string {
	return binaryPath + ".upgrade-pending.json"
}

// ConsumePendingUpgrade checks if a previous restart completed an upgrade, removes
// the marker and backup file, and returns the marker so the agent can report success.
func ConsumePendingUpgrade(binaryPath, currentVersion string) (*PendingMarker, bool) {
	if strings.TrimSpace(binaryPath) == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, false
		}
		binaryPath = exe
	}
	markerPath := pendingMarkerPath(binaryPath)
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		return nil, false
	}
	var marker PendingMarker
	if err := json.Unmarshal(raw, &marker); err != nil {
		_ = os.Remove(markerPath)
		return nil, false
	}
	_ = os.Remove(markerPath)
	if marker.BackupPath != "" {
		_ = os.Remove(marker.BackupPath)
	}
	if marker.JobID == "" {
		return nil, false
	}
	// Caller reports succeeded with currentVersion.
	_ = currentVersion
	return &marker, true
}

// Updater executes download with mirror fallback, mandatory SHA-256 + Ed25519 verification,
// backup, atomic swap, health check, systemd restart, and automatic rollback on failure.
type Updater struct {
	opts Options
}

func New(opts Options) *Updater {
	if strings.TrimSpace(opts.ServiceName) == "" {
		opts.ServiceName = defaultServiceName
	}
	if opts.HealthCheckTimeout <= 0 {
		opts.HealthCheckTimeout = defaultHealthCheckTimeout
	}
	if opts.MaxDownloadBytes <= 0 {
		opts.MaxDownloadBytes = defaultMaxDownloadBytes
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	if opts.RestartFunc == nil {
		opts.RestartFunc = defaultRestartService
	}
	if opts.HealthCheckFunc == nil {
		opts.HealthCheckFunc = defaultHealthCheck
	}
	return &Updater{opts: opts}
}

func (u *Updater) report(fn func(state, errMsg string), state, errMsg string) {
	if fn != nil {
		fn(state, errMsg)
	}
	if u.opts.ReportFunc != nil {
		u.opts.ReportFunc(state, errMsg)
	}
}

// Execute runs the full upgrade pipeline. It accepts an optional per-call reporter
// in addition to Options.ReportFunc.
func (u *Updater) Execute(ctx context.Context, req Request, report ...func(state, errMsg string)) Result {
	var callReport func(state, errMsg string)
	if len(report) > 0 {
		callReport = report[0]
	}

	fail := func(msg string) Result {
		u.report(callReport, StateFailed, msg)
		return Result{State: StateFailed, ErrorMsg: msg}
	}

	// 1. Pre-flight mandatory supply-chain validation before touching disk or network.
	pub := strings.TrimSpace(u.opts.PublicKeyBase64)
	if pub == "" || pub == PlaceholderPublicKey {
		return fail("upgrade rejected: agent release signing public_key is not configured")
	}
	if !isValidSHA256Hex(strings.ToLower(strings.TrimSpace(req.SHA256))) {
		return fail("upgrade rejected: invalid sha256 digest (expected 64 hex chars)")
	}
	if strings.TrimSpace(req.Signature) == "" {
		return fail("upgrade rejected: missing ed25519 release signature")
	}

	urls := collectCandidateURLs(req.AssetURL, req.MirrorURLs)
	if len(urls) == 0 {
		return fail("upgrade rejected: no valid http/https asset or mirror URL provided")
	}

	binaryPath := strings.TrimSpace(u.opts.BinaryPath)
	if binaryPath == "" {
		exe, err := os.Executable()
		if err != nil {
			return fail(fmt.Sprintf("resolve executable path: %v", err))
		}
		binaryPath = exe
	}
	if resolved, err := filepath.EvalSymlinks(binaryPath); err == nil {
		binaryPath = resolved
	}
	dir := filepath.Dir(binaryPath)

	// 2. Download with automatic mirror URL fallback into same-directory temp file.
	u.report(callReport, StateDownloading, "")
	tmpPath, actualSHA, err := u.downloadWithFallback(ctx, urls, dir)
	if err != nil {
		return fail(fmt.Sprintf("download failed across %d candidate URL(s): %v", len(urls), err))
	}
	defer func() {
		// Cleanup temp file if still present on early abort.
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	// 3. Mandatory SHA-256 + Ed25519 offline signature verification gate.
	u.report(callReport, StateVerifying, "")
	if err := VerifyFileDigestAndSignature(pub, actualSHA, req.SHA256, req.Signature); err != nil {
		return fail(fmt.Sprintf("verification failed (package rejected): %v", err))
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		return fail(fmt.Sprintf("chmod staging binary: %v", err))
	}

	// 4. Backup existing binary and atomically swap new binary into place.
	u.report(callReport, StateApplying, "")
	backupPath := binaryPath + ".bak"
	if err := copyFileSynced(binaryPath, backupPath); err != nil {
		return fail(fmt.Sprintf("backup current binary: %v", err))
	}

	if err := atomicReplaceFile(tmpPath, binaryPath); err != nil {
		_ = os.Remove(backupPath)
		return fail(fmt.Sprintf("atomic replace failed: %v", err))
	}
	tmpPath = "" // ownership transferred to binaryPath

	rollback := func(reason string) Result {
		if rbErr := atomicReplaceFile(backupPath, binaryPath); rbErr != nil {
			msg := fmt.Sprintf("%s; CRITICAL rollback error: %v", reason, rbErr)
			u.report(callReport, StateFailed, msg)
			return Result{State: StateFailed, ErrorMsg: msg}
		}
		_ = os.Remove(pendingMarkerPath(binaryPath))
		_ = os.Remove(backupPath)
		msg := fmt.Sprintf("%s; rolled back to previous binary", reason)
		u.report(callReport, StateRolledBack, msg)
		return Result{State: StateRolledBack, ErrorMsg: msg}
	}

	// 5. Post-swap health check before restarting systemd unit.
	hcCtx, hcCancel := context.WithTimeout(ctx, u.opts.HealthCheckTimeout)
	hcErr := u.opts.HealthCheckFunc(hcCtx, binaryPath, req.TargetVersion)
	hcCancel()
	if hcErr != nil {
		return rollback(fmt.Sprintf("health check failed: %v", hcErr))
	}

	// 6. Write pending marker so freshly restarted process can confirm success, then trigger restart.
	marker := PendingMarker{
		JobID:         req.JobID,
		TargetVersion: req.TargetVersion,
		BackupPath:    backupPath,
	}
	if mBytes, mErr := json.Marshal(marker); mErr == nil {
		_ = os.WriteFile(pendingMarkerPath(binaryPath), mBytes, 0o600)
	}

	restartCtx, restartCancel := context.WithTimeout(ctx, 30*time.Second)
	restartErr := u.opts.RestartFunc(restartCtx, u.opts.ServiceName)
	restartCancel()
	if restartErr != nil {
		return rollback(fmt.Sprintf("restart failed: %v", restartErr))
	}

	// If RestartFunc succeeded without terminating this process (e.g. test harness / non-systemd),
	// clear marker and backup and report succeeded directly.
	_ = os.Remove(pendingMarkerPath(binaryPath))
	_ = os.Remove(backupPath)
	u.report(callReport, StateSucceeded, "")
	return Result{State: StateSucceeded}
}

func collectCandidateURLs(primary string, mirrors []string) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		if _, dup := seen[raw]; dup {
			return
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	add(primary)
	for _, m := range mirrors {
		add(m)
	}
	return out
}

func (u *Updater) downloadWithFallback(ctx context.Context, urls []string, dir string) (tmpPath string, shaHex string, err error) {
	var lastErr error
	for _, rawURL := range urls {
		path, digest, dlErr := u.downloadSingle(ctx, rawURL, dir)
		if dlErr == nil {
			return path, digest, nil
		}
		lastErr = dlErr
	}
	return "", "", lastErr
}

func (u *Updater) downloadSingle(ctx context.Context, rawURL, dir string) (tmpPath string, shaHex string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", "", fmt.Errorf("build download request: %w", err)
	}
	resp, err := u.opts.HTTPClient.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("GET %s: %w", rawURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("GET %s returned HTTP %d", rawURL, resp.StatusCode)
	}

	tmp, err := os.CreateTemp(dir, ".cyberprobe-upgrade-*")
	if err != nil {
		return "", "", fmt.Errorf("create staging file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, u.opts.MaxDownloadBytes+1)
	written, err := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if err != nil {
		cleanup()
		return "", "", fmt.Errorf("stream download from %s: %w", rawURL, err)
	}
	if written == 0 {
		cleanup()
		return "", "", fmt.Errorf("empty download from %s", rawURL)
	}
	if written > u.opts.MaxDownloadBytes {
		cleanup()
		return "", "", fmt.Errorf("download exceeds max allowed size (%d bytes)", u.opts.MaxDownloadBytes)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", "", fmt.Errorf("fsync staging file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", "", fmt.Errorf("close staging file: %w", err)
	}
	return tmpName, hex.EncodeToString(hasher.Sum(nil)), nil
}

func copyFileSynced(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()

	info, err := in.Stat()
	if err != nil {
		return err
	}

	tmpDst := dst + ".tmp"
	out, err := os.OpenFile(tmpDst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpDst)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpDst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpDst)
		return err
	}
	return atomicReplaceFile(tmpDst, dst)
}

func defaultHealthCheck(ctx context.Context, binaryPath, _ string) error {
	cmd := exec.CommandContext(ctx, binaryPath, "-version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("binary -version check failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func defaultRestartService(ctx context.Context, serviceName string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("automatic systemd restart is only supported on Linux")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl not found: %w", err)
	}
	cmd := exec.CommandContext(ctx, "systemctl", "restart", serviceName)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl restart %s: %v (%s)", serviceName, err, strings.TrimSpace(string(out)))
	}
	return nil
}
