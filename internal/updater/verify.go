package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	PlaceholderPublicKey = "REPLACE_WITH_ED25519_PUBLIC_KEY_B64"
	signingDomainPrefix  = "cyberprobe-release-v1:"
)

// SigningMessage returns the domain-separated canonical bytes signed by the offline release key.
func SigningMessage(sha256Hex string) []byte {
	return []byte(signingDomainPrefix + strings.ToLower(strings.TrimSpace(sha256Hex)))
}

// GenerateSigningKeypair creates a new Ed25519 keypair encoded in standard base64.
// The private key must be stored offline and never committed to any public repository.
func GenerateSigningKeypair() (pubB64 string, privB64 string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv), nil
}

// SignSHA256 signs a 64-character SHA-256 hex digest using a base64-encoded Ed25519 private key.
func SignSHA256(privB64, sha256Hex string) (string, error) {
	digest := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !isValidSHA256Hex(digest) {
		return "", fmt.Errorf("invalid sha256 hex digest (must be 64 hex chars)")
	}
	privBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privB64))
	if err != nil {
		return "", fmt.Errorf("decode ed25519 private key: %w", err)
	}
	if len(privBytes) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid ed25519 private key size: got %d, want %d", len(privBytes), ed25519.PrivateKeySize)
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), SigningMessage(digest))
	return base64.StdEncoding.EncodeToString(sig), nil
}

// SignFile streams a release binary to compute its SHA-256 hex digest and Ed25519 signature.
func SignFile(privB64, filePath string) (sha256Hex string, sigB64 string, err error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", "", fmt.Errorf("open file %q: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", "", fmt.Errorf("hash file %q: %w", filePath, err)
	}
	sha256Hex = hex.EncodeToString(h.Sum(nil))
	sigB64, err = SignSHA256(privB64, sha256Hex)
	if err != nil {
		return "", "", err
	}
	return sha256Hex, sigB64, nil
}

// VerifyFileDigestAndSignature enforces the mandatory supply-chain verification gate.
// Both SHA-256 digest match and Ed25519 offline signature verification must pass;
// there is intentionally no option to bypass either check.
func VerifyFileDigestAndSignature(pubB64, actualSHA256Hex, expectedSHA256Hex, sigB64 string) error {
	pubB64 = strings.TrimSpace(pubB64)
	if pubB64 == "" || pubB64 == PlaceholderPublicKey {
		return fmt.Errorf("release signing public key is not configured")
	}

	expected := strings.ToLower(strings.TrimSpace(expectedSHA256Hex))
	if !isValidSHA256Hex(expected) {
		return fmt.Errorf("invalid expected sha256 digest (must be 64 hex chars)")
	}
	actual := strings.ToLower(strings.TrimSpace(actualSHA256Hex))
	if !isValidSHA256Hex(actual) {
		return fmt.Errorf("invalid computed sha256 digest")
	}
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("sha256 mismatch: expected %s, got %s", expected, actual)
	}

	sigB64 = strings.TrimSpace(sigB64)
	if sigB64 == "" {
		return fmt.Errorf("missing ed25519 release signature")
	}
	pubBytes, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid ed25519 public key")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("invalid ed25519 signature encoding or length")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), SigningMessage(actual), sigBytes) {
		return fmt.Errorf("ed25519 signature verification failed")
	}
	return nil
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
