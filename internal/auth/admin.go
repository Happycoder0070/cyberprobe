package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	passwordScheme     = "pbkdf2_sha256"
	passwordIterations = 120000
	passwordSaltLen    = 16
	passwordKeyLen     = 32
	sessionTokenBytes  = 32
)

// HashPassword produces a salted PBKDF2-HMAC-SHA256 hash suitable for server config storage.
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", fmt.Errorf("password must be at least 8 characters")
	}
	salt := make([]byte, passwordSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	dk, err := pbkdf2.Key(sha256.New, password, salt, passwordIterations, passwordKeyLen)
	if err != nil {
		return "", fmt.Errorf("derive password key: %w", err)
	}
	return fmt.Sprintf(
		"%s$%d$%s$%s",
		passwordScheme,
		passwordIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies a plaintext password against a stored pbkdf2_sha256 hash in constant time.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != passwordScheme {
		return false
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters < 10000 || iters > 2000000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(expected) < 16 {
		return false
	}
	actual, err := pbkdf2.Key(sha256.New, password, salt, iters, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// GenerateEphemeralPassword generates a strong random password for unconfigured local dev boots.
func GenerateEphemeralPassword() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate ephemeral password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Session represents an authenticated admin browser session.
type Session struct {
	Username  string
	ExpiresAt time.Time
}

// SessionManager stores active admin sessions in memory (bounded, low-RAM footprint).
type SessionManager struct {
	ttl      time.Duration
	mu       sync.RWMutex
	sessions map[string]Session
}

func NewSessionManager(ttl time.Duration) *SessionManager {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &SessionManager{
		ttl:      ttl,
		sessions: make(map[string]Session),
	}
}

// Create issues a new random session token for the given username.
func (m *SessionManager) Create(username string) (string, Session, error) {
	buf := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", Session{}, fmt.Errorf("generate session token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	sess := Session{
		Username:  username,
		ExpiresAt: time.Now().UTC().Add(m.ttl),
	}

	m.mu.Lock()
	m.pruneLocked(time.Now().UTC())
	// Cap total concurrent sessions to avoid memory abuse on low-RAM VPS.
	if len(m.sessions) >= 128 {
		for k := range m.sessions {
			delete(m.sessions, k)
			break
		}
	}
	m.sessions[token] = sess
	m.mu.Unlock()

	return token, sess, nil
}

// Validate checks whether a session token exists and has not expired.
func (m *SessionManager) Validate(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	now := time.Now().UTC()
	m.mu.RLock()
	sess, ok := m.sessions[token]
	m.mu.RUnlock()
	if !ok {
		return Session{}, false
	}
	if now.After(sess.ExpiresAt) {
		m.Revoke(token)
		return Session{}, false
	}
	return sess, true
}

// Revoke deletes an active session token.
func (m *SessionManager) Revoke(token string) {
	if token == "" {
		return
	}
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

func (m *SessionManager) pruneLocked(now time.Time) {
	for k, s := range m.sessions {
		if now.After(s.ExpiresAt) {
			delete(m.sessions, k)
		}
	}
}
