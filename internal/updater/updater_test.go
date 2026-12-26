package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Of(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestUpdaterRejectsBadSHA256AndBadSignature(t *testing.T) {
	pub, priv, err := GenerateSigningKeypair()
	if err != nil {
		t.Fatalf("GenerateSigningKeypair: %v", err)
	}

	oldBytes := []byte("OLD_BINARY_CONTENT_V1")
	newBytes := []byte("NEW_BINARY_CONTENT_V2")
	goodSHA := sha256Of(newBytes)
	goodSig, err := SignSHA256(priv, goodSHA)
	if err != nil {
		t.Fatalf("SignSHA256: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBytes)
	}))
	defer ts.Close()

	dir := t.TempDir()
	binPath := filepath.Join(dir, "cyberprobe-agent")
	if err := os.WriteFile(binPath, oldBytes, 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	noopOK := func(context.Context, string) error { return nil }
	hcOK := func(context.Context, string, string) error { return nil }

	// 1. Missing public key must reject.
	uNoKey := New(Options{BinaryPath: binPath, PublicKeyBase64: "", RestartFunc: noopOK, HealthCheckFunc: hcOK})
	res := uNoKey.Execute(context.Background(), Request{JobID: "j1", TargetVersion: "0.5.0", AssetURL: ts.URL, SHA256: goodSHA, Signature: goodSig})
	if res.State != StateFailed {
		t.Fatalf("expected failed when public key missing, got %+v", res)
	}

	// 2. Wrong SHA-256 must reject.
	u := New(Options{BinaryPath: binPath, PublicKeyBase64: pub, RestartFunc: noopOK, HealthCheckFunc: hcOK})
	badSHA := strings.Repeat("0", 64)
	res = u.Execute(context.Background(), Request{JobID: "j2", TargetVersion: "0.5.0", AssetURL: ts.URL, SHA256: badSHA, Signature: goodSig})
	if res.State != StateFailed || !strings.Contains(res.ErrorMsg, "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch failure, got %+v", res)
	}

	// 3. Valid SHA-256 with tampered signature must reject.
	_, otherPriv, _ := GenerateSigningKeypair()
	wrongSig, _ := SignSHA256(otherPriv, goodSHA)
	res = u.Execute(context.Background(), Request{JobID: "j3", TargetVersion: "0.5.0", AssetURL: ts.URL, SHA256: goodSHA, Signature: wrongSig})
	if res.State != StateFailed || !strings.Contains(res.ErrorMsg, "signature verification failed") {
		t.Fatalf("expected signature verification failure, got %+v", res)
	}

	// Original binary MUST be untouched.
	got, _ := os.ReadFile(binPath)
	if string(got) != string(oldBytes) {
		t.Fatalf("binary was modified despite rejected upgrades: got %q", string(got))
	}
}

func TestUpdaterMirrorFallbackAndSuccess(t *testing.T) {
	pub, priv, err := GenerateSigningKeypair()
	if err != nil {
		t.Fatalf("GenerateSigningKeypair: %v", err)
	}
	oldBytes := []byte("OLD_BINARY_V1")
	newBytes := []byte("NEW_SIGNED_BINARY_V2")
	sha := sha256Of(newBytes)
	sig, _ := SignSHA256(priv, sha)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/primary" {
			http.Error(w, "mirror unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(newBytes)
	}))
	defer ts.Close()

	dir := t.TempDir()
	binPath := filepath.Join(dir, "cyberprobe-agent")
	_ = os.WriteFile(binPath, oldBytes, 0o755)

	var states []string
	u := New(Options{
		BinaryPath:      binPath,
		PublicKeyBase64: pub,
		HealthCheckFunc: func(context.Context, string, string) error { return nil },
		RestartFunc:     func(context.Context, string) error { return nil },
		ReportFunc:      func(state, _ string) { states = append(states, state) },
	})

	res := u.Execute(context.Background(), Request{
		JobID:         "j-mirror",
		TargetVersion: "0.5.0",
		AssetURL:      ts.URL + "/primary",
		MirrorURLs:    []string{ts.URL + "/mirror"},
		SHA256:        sha,
		Signature:     sig,
	})
	if res.State != StateSucceeded {
		t.Fatalf("expected mirror fallback upgrade to succeed, got %+v", res)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != string(newBytes) {
		t.Fatalf("expected updated binary %q, got %q", string(newBytes), string(got))
	}
	if _, err := os.Stat(binPath + ".bak"); !os.IsNotExist(err) {
		t.Fatal("expected backup file to be cleaned up after success")
	}
	if len(states) < 3 || states[len(states)-1] != StateSucceeded {
		t.Fatalf("unexpected state progression: %v", states)
	}
}

func TestUpdaterAutoRollbackOnRestartAndHealthCheckFailure(t *testing.T) {
	pub, priv, _ := GenerateSigningKeypair()
	oldBytes := []byte("STABLE_OLD_AGENT_V1")
	newBytes := []byte("BAD_RESTART_AGENT_V2")
	sha := sha256Of(newBytes)
	sig, _ := SignSHA256(priv, sha)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBytes)
	}))
	defer ts.Close()

	dir := t.TempDir()
	binPath := filepath.Join(dir, "cyberprobe-agent")
	_ = os.WriteFile(binPath, oldBytes, 0o755)

	// Case 1: Restart failure -> auto rollback.
	uRestartFail := New(Options{
		BinaryPath:      binPath,
		PublicKeyBase64: pub,
		HealthCheckFunc: func(context.Context, string, string) error { return nil },
		RestartFunc:     func(context.Context, string) error { return errors.New("systemd unit failed to start") },
	})
	res := uRestartFail.Execute(context.Background(), Request{
		JobID:         "j-rb-restart",
		TargetVersion: "0.5.0",
		AssetURL:      ts.URL,
		SHA256:        sha,
		Signature:     sig,
	})
	if res.State != StateRolledBack || !strings.Contains(res.ErrorMsg, "systemd unit failed") {
		t.Fatalf("expected rolled_back on restart failure, got %+v", res)
	}
	got, _ := os.ReadFile(binPath)
	if string(got) != string(oldBytes) {
		t.Fatalf("expected binary rolled back to %q, got %q", string(oldBytes), string(got))
	}

	// Case 2: Health check failure -> auto rollback.
	uHCFail := New(Options{
		BinaryPath:      binPath,
		PublicKeyBase64: pub,
		HealthCheckFunc: func(context.Context, string, string) error { return errors.New("version probe exited 1") },
		RestartFunc:     func(context.Context, string) error { return nil },
	})
	res = uHCFail.Execute(context.Background(), Request{
		JobID:         "j-rb-hc",
		TargetVersion: "0.5.0",
		AssetURL:      ts.URL,
		SHA256:        sha,
		Signature:     sig,
	})
	if res.State != StateRolledBack || !strings.Contains(res.ErrorMsg, "health check failed") {
		t.Fatalf("expected rolled_back on health check failure, got %+v", res)
	}
	got, _ = os.ReadFile(binPath)
	if string(got) != string(oldBytes) {
		t.Fatalf("expected binary rolled back to %q, got %q", string(oldBytes), string(got))
	}
}
