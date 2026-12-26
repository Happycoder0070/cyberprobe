package auth

import (
	"strings"
	"testing"
)

func TestGenerateAndVerifyNodeToken(t *testing.T) {
	plain, hash, err := GenerateNodeToken()
	if err != nil {
		t.Fatalf("GenerateNodeToken failed: %v", err)
	}
	if !strings.HasPrefix(plain, NodeTokenPrefix) {
		t.Fatalf("expected token prefix %q, got %q", NodeTokenPrefix, plain)
	}
	if len(hash) != 64 {
		t.Fatalf("expected 64-char sha256 hex hash, got len %d", len(hash))
	}
	if !VerifyToken(plain, hash) {
		t.Fatal("VerifyToken returned false for matching token")
	}
	if VerifyToken(plain+"x", hash) {
		t.Fatal("VerifyToken returned true for tampered token")
	}
	if VerifyToken("", hash) || VerifyToken(plain, "") {
		t.Fatal("VerifyToken must reject empty inputs")
	}
}

func TestMaskToken(t *testing.T) {
	plain, _, err := GenerateNodeToken()
	if err != nil {
		t.Fatalf("GenerateNodeToken failed: %v", err)
	}
	masked := MaskToken(plain)
	if masked == plain {
		t.Fatal("MaskToken did not redact token")
	}
	if !strings.HasPrefix(masked, NodeTokenPrefix+"****") {
		t.Fatalf("unexpected masked format: %q", masked)
	}
	if MaskToken("short") != "****" {
		t.Fatalf("expected short token to mask completely, got %q", MaskToken("short"))
	}
}

func TestExtractBearerToken(t *testing.T) {
	if got := ExtractBearerToken("Bearer cp_node_demo123"); got != "cp_node_demo123" {
		t.Fatalf("unexpected bearer token: %q", got)
	}
	if got := ExtractBearerToken("bearer   cp_node_demo123  "); got != "cp_node_demo123" {
		t.Fatalf("case-insensitive bearer parse failed: %q", got)
	}
	if got := ExtractBearerToken("Basic abc"); got != "" {
		t.Fatalf("expected empty token for non-Bearer scheme, got %q", got)
	}
}
