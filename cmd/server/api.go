package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Happycoder0070/cyberprobe/internal/auth"
	"github.com/Happycoder0070/cyberprobe/internal/protocol"
	"github.com/Happycoder0070/cyberprobe/internal/storage"
)

const (
	sessionCookieName  = "cp_session"
	maxJSONBodyBytes   = 16 * 1024
	loginMaxFailures   = 10
	loginWindowSeconds = 300
)

// API exposes control-plane authentication, node management, and metrics endpoints.
type API struct {
	store         *storage.Store
	hub           *Hub
	sessions      *auth.SessionManager
	adminUsername string
	adminPassHash string
	publicWSURL   string

	loginMu  sync.Mutex
	failures map[string][]time.Time
}

func NewAPI(store *storage.Store, hub *Hub, sessions *auth.SessionManager, adminUser, adminPassHash, publicWSURL string) *API {
	return &API{
		store:         store,
		hub:           hub,
		sessions:      sessions,
		adminUsername: adminUser,
		adminPassHash: adminPassHash,
		publicWSURL:   publicWSURL,
		failures:      make(map[string][]time.Time),
	}
}

func (a *API) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/login", a.withSecurityHeaders(a.handleLogin))
	mux.HandleFunc("POST /api/auth/logout", a.withSecurityHeaders(a.handleLogout))
	mux.HandleFunc("GET /api/auth/me", a.withSecurityHeaders(a.handleMe))

	mux.HandleFunc("GET /api/nodes", a.requireAdmin(a.handleListNodes))
	mux.HandleFunc("POST /api/nodes", a.requireAdmin(a.handleCreateNode))
	mux.HandleFunc("PATCH /api/nodes/{id}", a.requireAdmin(a.handleRenameNode))
	mux.HandleFunc("POST /api/nodes/{id}/revoke", a.requireAdmin(a.handleRevokeNode))
	mux.HandleFunc("POST /api/nodes/{id}/rotate-token", a.requireAdmin(a.handleRotateNodeToken))
	mux.HandleFunc("DELETE /api/nodes/{id}", a.requireAdmin(a.handleDeleteNode))
	mux.HandleFunc("GET /api/nodes/{id}/metrics", a.requireAdmin(a.handleNodeMetrics))

	mux.HandleFunc("GET /api/security/events", a.requireAdmin(a.handleListSecurityEvents))
	mux.HandleFunc("PATCH /api/security/events/{id}", a.requireAdmin(a.handleUpdateSecurityEventStatus))

	mux.HandleFunc("GET /api/upgrades", a.requireAdmin(a.handleListUpgrades))
	mux.HandleFunc("POST /api/nodes/{id}/upgrade", a.requireAdmin(a.handleTriggerUpgrade))

	mux.HandleFunc("GET /ws/ui", a.requireAdmin(a.hub.HandleUIWS))
}

func (a *API) withSecurityHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next(w, r)
	}
}

func (a *API) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return a.withSecurityHeaders(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookieName)
		if err != nil || c.Value == "" {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if _, ok := a.sessions.Validate(c.Value); !ok {
			writeJSONError(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
		next(w, r)
	})
}

func (a *API) handleLogin(w http.ResponseWriter, r *http.Request) {
	clientIP := remoteIP(r)
	if a.isLoginRateLimited(clientIP) {
		writeJSONError(w, http.StatusTooManyRequests, "too many login attempts; please wait")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(a.adminUsername)) == 1
	passOK := auth.VerifyPassword(req.Password, a.adminPassHash)
	if !userOK || !passOK {
		a.recordLoginFailure(clientIP)
		writeJSONError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	token, sess, err := a.sessions.Create(a.adminUsername)
	if err != nil {
		log.Printf("[api] create session failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "session creation failed")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPS(r),
		Expires:  sess.ExpiresAt,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      sess.Username,
		"expires_at":    sess.ExpiresAt.Unix(),
	})
}

func (a *API) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		a.sessions.Revoke(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isHTTPS(r),
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (a *API) handleMe(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if sess, ok := a.sessions.Validate(c.Value); ok {
			writeJSON(w, http.StatusOK, map[string]any{
				"authenticated": true,
				"username":      sess.Username,
				"expires_at":    sess.ExpiresAt.Unix(),
				"version":       Version,
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": false,
		"version":       Version,
	})
}

func (a *API) handleListNodes(w http.ResponseWriter, r *http.Request) {
	currentMonth := time.Now().UTC().Format("2006-01")
	if a.hub != nil {
		currentMonth = a.hub.CurrentTrafficMonth()
	}
	nodes, err := a.store.ListNodesWithLatestMetricsForMonth(r.Context(), currentMonth)
	if err != nil {
		log.Printf("[api] list nodes failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load nodes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes":           nodes,
		"connected_nodes": a.hub.ConnectedCount(),
		"server_time":     time.Now().UTC().Unix(),
		"traffic_month":   currentMonth,
	})
}

func (a *API) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		writeJSONError(w, http.StatusBadRequest, "name must be 1-64 characters")
		return
	}

	nodeID, err := auth.GenerateNodeID()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to allocate node id")
		return
	}
	plainToken, tokenHash, err := auth.GenerateNodeToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate node token")
		return
	}

	node, err := a.store.CreateNode(r.Context(), nodeID, name, tokenHash)
	if err != nil {
		log.Printf("[api] create node failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to create node")
		return
	}

	log.Printf("[api] created node id=%s name=%q token=%s", node.ID, node.Name, auth.MaskToken(plainToken))
	a.hub.BroadcastUI(UIEvent{
		Type:   "node_created",
		NodeID: node.ID,
		Node:   &node,
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"node":                 node,
		"token":                plainToken,
		"agent_config_snippet": a.buildAgentSnippet(plainToken),
	})
}

func (a *API) handleRenameNode(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 64 {
		writeJSONError(w, http.StatusBadRequest, "name must be 1-64 characters")
		return
	}

	node, err := a.store.UpdateNodeName(r.Context(), nodeID, name)
	if err != nil {
		if errors.Is(err, storage.ErrNodeNotFound) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		log.Printf("[api] rename node %s failed: %v", nodeID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to update node")
		return
	}

	log.Printf("[api] renamed node id=%s name=%q", node.ID, node.Name)
	a.hub.BroadcastUI(UIEvent{
		Type:   "node_updated",
		NodeID: node.ID,
		Node:   &node,
	})
	writeJSON(w, http.StatusOK, map[string]any{"node": node})
}

func (a *API) handleRevokeNode(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	node, err := a.store.RevokeNodeToken(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, storage.ErrNodeNotFound) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		log.Printf("[api] revoke node %s failed: %v", nodeID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to revoke node token")
		return
	}

	disconnected := a.hub.DisconnectNode(nodeID, "token revoked")
	log.Printf("[api] revoked node id=%s disconnected=%v", node.ID, disconnected)

	a.hub.BroadcastUI(UIEvent{
		Type:   "node_revoked",
		NodeID: node.ID,
		Node:   &node,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"node":         node,
		"disconnected": disconnected,
	})
}

func (a *API) handleRotateNodeToken(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	plainToken, tokenHash, err := auth.GenerateNodeToken()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to generate new token")
		return
	}

	node, err := a.store.RotateNodeToken(r.Context(), nodeID, tokenHash)
	if err != nil {
		if errors.Is(err, storage.ErrNodeNotFound) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		log.Printf("[api] rotate token %s failed: %v", nodeID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to rotate token")
		return
	}

	disconnected := a.hub.DisconnectNode(nodeID, "token rotated")
	log.Printf("[api] rotated token node=%s token=%s disconnected=%v", node.ID, auth.MaskToken(plainToken), disconnected)

	a.hub.BroadcastUI(UIEvent{
		Type:   "node_updated",
		NodeID: node.ID,
		Node:   &node,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"node":                 node,
		"token":                plainToken,
		"disconnected":         disconnected,
		"agent_config_snippet": a.buildAgentSnippet(plainToken),
	})
}

func (a *API) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	// Per security rule: revoke token first, disconnect live agent, then delete record.
	if _, err := a.store.RevokeNodeToken(r.Context(), nodeID); err != nil {
		if errors.Is(err, storage.ErrNodeNotFound) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		log.Printf("[api] pre-delete revoke failed node=%s: %v", nodeID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to revoke node prior to delete")
		return
	}

	disconnected := a.hub.DisconnectNode(nodeID, "node deleted")
	if err := a.store.DeleteNode(r.Context(), nodeID); err != nil && !errors.Is(err, storage.ErrNodeNotFound) {
		log.Printf("[api] delete node %s failed: %v", nodeID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to delete node")
		return
	}

	log.Printf("[api] deleted node id=%s disconnected=%v", nodeID, disconnected)
	a.hub.BroadcastUI(UIEvent{
		Type:   "node_deleted",
		NodeID: nodeID,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":      true,
		"node_id":      nodeID,
		"disconnected": disconnected,
	})
}

func (a *API) handleNodeMetrics(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	if _, err := a.store.GetNodeByID(r.Context(), nodeID); err != nil {
		if errors.Is(err, storage.ErrNodeNotFound) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load node")
		return
	}

	hours := 1
	if hStr := r.URL.Query().Get("hours"); hStr != "" {
		if parsed, err := strconv.Atoi(hStr); err == nil && parsed >= 1 && parsed <= 168 {
			hours = parsed
		}
	}
	limit := 120
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if parsed, err := strconv.Atoi(lStr); err == nil && parsed >= 10 && parsed <= 360 {
			limit = parsed
		}
	}

	sinceTS := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Unix()
	metrics, err := a.store.ListNodeMetricsRaw(r.Context(), nodeID, sinceTS, limit)
	if err != nil {
		log.Printf("[api] load metrics node=%s failed: %v", nodeID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load metrics")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": nodeID,
		"metrics": metrics,
	})
}

func (a *API) handleListSecurityEvents(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	limit := 50
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if parsed, err := strconv.Atoi(lStr); err == nil && parsed >= 1 && parsed <= 100 {
			limit = parsed
		}
	}

	events, err := a.store.ListSecurityEvents(r.Context(), storage.SecurityEventFilter{
		NodeID: nodeID,
		Status: status,
		Limit:  limit,
	})
	if err != nil {
		log.Printf("[api] list security events failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load security events")
		return
	}
	openCount, err := a.store.CountOpenSecurityEvents(r.Context())
	if err != nil {
		log.Printf("[api] count open security events failed: %v", err)
		openCount = 0
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events":     events,
		"open_count": openCount,
	})
}

func (a *API) handleUpdateSecurityEventStatus(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimSpace(r.PathValue("id"))
	eventID, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil || eventID <= 0 {
		writeJSONError(w, http.StatusBadRequest, "invalid event id")
		return
	}

	var req struct {
		Status string `json:"status"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	status := strings.TrimSpace(req.Status)
	switch status {
	case storage.EventStatusOpen, storage.EventStatusAck, storage.EventStatusMuted:
	default:
		writeJSONError(w, http.StatusBadRequest, "status must be open, ack, or muted")
		return
	}

	ev, err := a.store.UpdateSecurityEventStatus(r.Context(), eventID, status)
	if err != nil {
		if errors.Is(err, storage.ErrEventNotFound) {
			writeJSONError(w, http.StatusNotFound, "security event not found")
			return
		}
		log.Printf("[api] update security event %d failed: %v", eventID, err)
		writeJSONError(w, http.StatusInternalServerError, "failed to update event status")
		return
	}

	openCount, _ := a.store.CountOpenSecurityEvents(r.Context())
	a.hub.BroadcastUI(UIEvent{
		Type:   "security_event_updated",
		NodeID: ev.NodeID,
		Event:  &ev,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"event":      ev,
		"open_count": openCount,
	})
}

func (a *API) handleListUpgrades(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	limit := 30
	if lStr := r.URL.Query().Get("limit"); lStr != "" {
		if parsed, err := strconv.Atoi(lStr); err == nil && parsed >= 1 && parsed <= 100 {
			limit = parsed
		}
	}
	jobs, err := a.store.ListUpgradeJobs(r.Context(), nodeID, limit)
	if err != nil {
		log.Printf("[api] list upgrade jobs failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to load upgrade jobs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func (a *API) handleTriggerUpgrade(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.PathValue("id"))
	node, err := a.store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, storage.ErrNodeNotFound) {
			writeJSONError(w, http.StatusNotFound, "node not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "failed to load node")
		return
	}
	if node.Status == storage.NodeStatusRevoked {
		writeJSONError(w, http.StatusConflict, "cannot upgrade a revoked node")
		return
	}

	var req struct {
		TargetVersion string   `json:"target_version"`
		AssetURL      string   `json:"asset_url"`
		MirrorURLs    []string `json:"mirror_urls"`
		SHA256        string   `json:"sha256"`
		Signature     string   `json:"signature"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request payload")
		return
	}

	req.TargetVersion = strings.TrimSpace(req.TargetVersion)
	req.AssetURL = strings.TrimSpace(req.AssetURL)
	req.SHA256 = strings.ToLower(strings.TrimSpace(req.SHA256))
	req.Signature = strings.TrimSpace(req.Signature)

	if req.TargetVersion == "" || len(req.TargetVersion) > 64 {
		writeJSONError(w, http.StatusBadRequest, "target_version is required (1-64 chars)")
		return
	}
	if !isValidHTTPURL(req.AssetURL) {
		writeJSONError(w, http.StatusBadRequest, "asset_url must be a valid http:// or https:// URL")
		return
	}
	cleanMirrors := make([]string, 0, len(req.MirrorURLs))
	for _, m := range req.MirrorURLs {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		if !isValidHTTPURL(m) {
			writeJSONError(w, http.StatusBadRequest, "all mirror_urls must be valid http:// or https:// URLs")
			return
		}
		cleanMirrors = append(cleanMirrors, m)
	}
	if len(req.SHA256) != 64 {
		writeJSONError(w, http.StatusBadRequest, "sha256 must be a 64-character hex digest")
		return
	}
	if _, err := hex.DecodeString(req.SHA256); err != nil {
		writeJSONError(w, http.StatusBadRequest, "sha256 must be valid hexadecimal")
		return
	}
	if req.Signature == "" {
		writeJSONError(w, http.StatusBadRequest, "ed25519 signature is required (cannot skip verification)")
		return
	}

	idBuf := make([]byte, 8)
	_, _ = rand.Read(idBuf)
	jobID := "upg-" + hex.EncodeToString(idBuf)

	job, err := a.store.CreateUpgradeJob(r.Context(), storage.UpgradeJob{
		ID:            jobID,
		NodeID:        node.ID,
		TargetVersion: req.TargetVersion,
		AssetURL:      req.AssetURL,
		SHA256:        req.SHA256,
		Signature:     req.Signature,
		State:         storage.UpgradeStatePending,
	})
	if err != nil {
		log.Printf("[api] create upgrade job failed: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "failed to create upgrade job")
		return
	}

	cmd := protocol.UpgradeCmdPayload{
		JobID:         job.ID,
		TargetVersion: job.TargetVersion,
		AssetURL:      job.AssetURL,
		MirrorURLs:    cleanMirrors,
		SHA256:        job.SHA256,
		Signature:     job.Signature,
	}
	if err := a.hub.SendUpgradeCmd(r.Context(), node.ID, cmd); err != nil {
		failedJob, _ := a.store.UpdateUpgradeJobState(r.Context(), job.ID, storage.UpgradeStateFailed, "dispatch failed: "+err.Error())
		a.hub.BroadcastUI(UIEvent{Type: "upgrade_status", NodeID: node.ID, UpgradeJob: &failedJob})
		writeJSONError(w, http.StatusConflict, "failed to dispatch upgrade: "+err.Error())
		return
	}

	dispatchedJob, err := a.store.UpdateUpgradeJobState(r.Context(), job.ID, storage.UpgradeStateDispatched, "")
	if err == nil {
		job = dispatchedJob
	}
	a.hub.BroadcastUI(UIEvent{Type: "upgrade_status", NodeID: node.ID, UpgradeJob: &job})
	log.Printf("[api] dispatched upgrade job=%s node=%s target=%s", job.ID, node.ID, job.TargetVersion)
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job})
}

func isValidHTTPURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func (a *API) buildAgentSnippet(plainToken string) string {
	return fmt.Sprintf(
		"server_url: %q\ntoken: %q\ncollect_interval_sec: 5\nheartbeat_interval_sec: 15\ndisk_path: \"/\"\ntls_insecure_skip_verify: false\n",
		a.publicWSURL,
		plainToken,
	)
}

func (a *API) isLoginRateLimited(ip string) bool {
	cutoff := time.Now().Add(-time.Duration(loginWindowSeconds) * time.Second)
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	list := a.failures[ip]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(a.failures, ip)
		return false
	}
	a.failures[ip] = kept
	return len(kept) >= loginMaxFailures
}

func (a *API) recordLoginFailure(ip string) {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()
	if len(a.failures) > 512 {
		// Prevent unbounded growth under spoofed floods.
		a.failures = make(map[string][]time.Time)
	}
	a.failures[ip] = append(a.failures[ip], time.Now())
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
