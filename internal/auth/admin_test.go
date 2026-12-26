package auth

import (
	"testing"
	"time"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("Correct-Horse-Battery-99!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if !VerifyPassword("Correct-Horse-Battery-99!", hash) {
		t.Fatal("VerifyPassword returned false for valid password")
	}
	if VerifyPassword("wrong-password", hash) {
		t.Fatal("VerifyPassword returned true for invalid password")
	}
	if VerifyPassword("Correct-Horse-Battery-99!", "malformed-hash") {
		t.Fatal("VerifyPassword must reject malformed hash")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("HashPassword must reject passwords shorter than 8 chars")
	}
}

func TestSessionManagerLifecycle(t *testing.T) {
	sm := NewSessionManager(100 * time.Millisecond)

	tok, sess, err := sm.Create("admin")
	if err != nil {
		t.Fatalf("Create session: %v", err)
	}
	if sess.Username != "admin" {
		t.Fatalf("unexpected username: %q", sess.Username)
	}

	got, ok := sm.Validate(tok)
	if !ok || got.Username != "admin" {
		t.Fatalf("expected valid session, got ok=%v sess=%+v", ok, got)
	}

	sm.Revoke(tok)
	if _, ok := sm.Validate(tok); ok {
		t.Fatal("revoked session must not validate")
	}

	// Verify TTL expiration.
	tok2, _, err := sm.Create("admin")
	if err != nil {
		t.Fatalf("Create session 2: %v", err)
	}
	time.Sleep(130 * time.Millisecond)
	if _, ok := sm.Validate(tok2); ok {
		t.Fatal("expired session must not validate")
	}
}
