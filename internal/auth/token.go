package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// NodeTokenPrefix identifies CyberProbe node authentication tokens.
	NodeTokenPrefix = "cp_node_"
	tokenByteLen    = 32
)

// GenerateNodeToken creates a cryptographically strong random node token and its SHA-256 hex digest.
// Only the hash should be persisted by the server; the plaintext token is displayed once to the operator.
func GenerateNodeToken() (plain string, hash string, err error) {
	buf := make([]byte, tokenByteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate random token: %w", err)
	}
	plain = NodeTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	hash = HashToken(plain)
	return plain, hash, nil
}

// GenerateNodeID creates a compact random identifier for a node (16 hex chars).
func GenerateNodeID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate node id: %w", err)
	}
	return "node-" + hex.EncodeToString(buf), nil
}

// HashToken returns the lowercase SHA-256 hex digest of a plaintext token.
func HashToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// VerifyToken checks whether a plaintext token matches the stored SHA-256 hex hash in constant time.
func VerifyToken(plain, expectedHash string) bool {
	if plain == "" || expectedHash == "" {
		return false
	}
	actual := HashToken(plain)
	if len(actual) != len(expectedHash) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expectedHash)) == 1
}

// MaskToken redacts a token so it can be safely written to logs without exposing credentials.
func MaskToken(token string) string {
	if len(token) <= 8 {
		return "****"
	}
	prefix := ""
	rest := token
	if strings.HasPrefix(token, NodeTokenPrefix) {
		prefix = NodeTokenPrefix
		rest = strings.TrimPrefix(token, NodeTokenPrefix)
	}
	if len(rest) <= 4 {
		return prefix + "****"
	}
	return prefix + "****" + rest[len(rest)-4:]
}

// ExtractBearerToken parses an HTTP Authorization header carrying a Bearer token.
func ExtractBearerToken(header string) string {
	header = strings.TrimSpace(header)
	if len(header) < len("Bearer ") {
		return ""
	}
	if !strings.EqualFold(header[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}
