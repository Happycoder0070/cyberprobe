package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Happycoder0070/cyberprobe/internal/auth"
	"github.com/Happycoder0070/cyberprobe/internal/notify"
	"github.com/Happycoder0070/cyberprobe/internal/storage"
	"github.com/Happycoder0070/cyberprobe/internal/updater"
	"github.com/Happycoder0070/cyberprobe/web"
)

// Version is overridden via -ldflags "-X main.Version=..." during release builds.
var Version = "0.5.0"

func main() {
	var (
		configPath      = flag.String("config", "", "path to server YAML configuration file")
		initNode        = flag.String("init-node", "", "create a node with the given remark, print its one-time token, and exit")
		genPasswordHash = flag.Bool("gen-password-hash", false, "hash a password from CYBERPROBE_ADMIN_PASSWORD or stdin and exit")
		genReleaseKey   = flag.Bool("gen-release-key", false, "generate an offline Ed25519 release signing keypair and exit")
		signFile        = flag.String("sign-file", "", "compute SHA-256 and Ed25519 signature for a release file using CYBERPROBE_SIGNING_PRIVATE_KEY")
		showVersion     = flag.Bool("version", false, "print server version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("cyberprobe-server %s\n", Version)
		return
	}

	if *genPasswordHash {
		if err := runGenPasswordHash(); err != nil {
			log.Fatalf("generate password hash failed: %v", err)
		}
		return
	}

	if *genReleaseKey {
		pub, priv, err := updater.GenerateSigningKeypair()
		if err != nil {
			log.Fatalf("generate release key failed: %v", err)
		}
		fmt.Printf("Ed25519 Release Signing Keypair (keep PRIVATE KEY strictly offline!):\n")
		fmt.Printf("  public_key:  %s\n", pub)
		fmt.Printf("  private_key: %s\n", priv)
		return
	}

	if *signFile != "" {
		priv := strings.TrimSpace(os.Getenv("CYBERPROBE_SIGNING_PRIVATE_KEY"))
		if priv == "" {
			log.Fatalf("CYBERPROBE_SIGNING_PRIVATE_KEY environment variable must be set")
		}
		shaHex, sig, err := updater.SignFile(priv, *signFile)
		if err != nil {
			log.Fatalf("sign file failed: %v", err)
		}
		fmt.Printf("sha256:    %s\n", shaHex)
		fmt.Printf("signature: %s\n", sig)
		return
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("load config failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	store, err := storage.Open(ctx, cfg.DBPath)
	if err != nil {
		log.Fatalf("init sqlite failed: %v", err)
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			log.Printf("close sqlite error: %v", closeErr)
		}
	}()

	if *initNode != "" {
		if err := runInitNode(ctx, store, *initNode); err != nil {
			log.Fatalf("init node failed: %v", err)
		}
		return
	}

	adminPassHash, ephemeralPass, err := resolveAdminPasswordHash(cfg.Admin)
	if err != nil {
		log.Fatalf("admin auth configuration error: %v", err)
	}
	if ephemeralPass != "" {
		log.Printf("[auth] no admin password configured; generated ephemeral session password for user=%q: %s", cfg.Admin.Username, ephemeralPass)
		log.Printf("[auth] set admin.password_hash in your private configs/server.yaml for persistent credentials")
	}

	var notifier notify.Notifier = notify.NoopNotifier{}
	var tgNotifier *notify.TelegramNotifier
	if cfg.Telegram.Enabled {
		tg, err := notify.NewTelegramNotifier(cfg.Telegram)
		if err != nil {
			log.Fatalf("telegram notifier configuration error: %v", err)
		}
		tg.Start(ctx)
		tgNotifier = tg
		notifier = tg
		defer tgNotifier.Close()
		log.Printf("[notify] telegram alerting enabled (min_severity=%s cooldown=%ds)", cfg.Telegram.MinSeverity, cfg.Telegram.CooldownSec)
	}

	hub := NewHubWithNotifier(store, cfg, notifier)
	go hub.RunJanitor(ctx, cfg.cleanupInterval())

	sessions := auth.NewSessionManager(cfg.sessionTTL())
	api := NewAPI(store, hub, sessions, cfg.Admin.Username, adminPassHash, cfg.PublicWSURL)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", api.withSecurityHeaders(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:")
		_, _ = w.Write(web.IndexHTML)
	}))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":          "ok",
			"version":         Version,
			"connected_nodes": hub.ConnectedCount(),
		})
	})
	mux.HandleFunc("GET /ws/agent", hub.HandleAgentWS)
	api.RegisterRoutes(mux)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("cyberprobe-server %s listening on http://%s (db=%s)", Version, cfg.ListenAddr, cfg.DBPath)
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		log.Printf("shutting down cyberprobe-server...")
		hub.CloseAll()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Printf("http shutdown error: %v", err)
		}
	case serveErr := <-errCh:
		if serveErr != nil {
			log.Fatalf("http server error: %v", serveErr)
		}
	}
}

func resolveAdminPasswordHash(ac AdminConfig) (hash string, ephemeral string, err error) {
	if h := strings.TrimSpace(ac.PasswordHash); h != "" {
		if !strings.HasPrefix(h, "pbkdf2_sha256$") {
			return "", "", fmt.Errorf("admin.password_hash must use pbkdf2_sha256 format (run -gen-password-hash)")
		}
		return h, "", nil
	}
	if p := strings.TrimSpace(ac.Password); p != "" {
		h, err := auth.HashPassword(p)
		if err != nil {
			return "", "", fmt.Errorf("hash admin.password: %w", err)
		}
		return h, "", nil
	}
	ephemeral, err = auth.GenerateEphemeralPassword()
	if err != nil {
		return "", "", err
	}
	h, err := auth.HashPassword(ephemeral)
	if err != nil {
		return "", "", err
	}
	return h, ephemeral, nil
}

func runGenPasswordHash() error {
	pw := strings.TrimSpace(os.Getenv("CYBERPROBE_ADMIN_PASSWORD"))
	if pw == "" {
		fmt.Fprint(os.Stderr, "Enter admin password (min 8 chars): ")
		reader := bufio.NewReader(os.Stdin)
		line, err := reader.ReadString('\n')
		if err != nil && len(line) == 0 {
			return fmt.Errorf("read password from stdin: %w", err)
		}
		pw = strings.TrimSpace(line)
	}
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	fmt.Println(hash)
	return nil
}

func runInitNode(ctx context.Context, store *storage.Store, name string) error {
	nodeID, err := auth.GenerateNodeID()
	if err != nil {
		return err
	}
	plainToken, tokenHash, err := auth.GenerateNodeToken()
	if err != nil {
		return err
	}
	node, err := store.CreateNode(ctx, nodeID, name, tokenHash)
	if err != nil {
		return err
	}

	fmt.Printf("Node created successfully (only token_hash is stored in SQLite):\n")
	fmt.Printf("  node_id: %s\n", node.ID)
	fmt.Printf("  name:    %s\n", node.Name)
	fmt.Printf("  token:   %s\n", plainToken)
	fmt.Printf("Save this token securely now; it will not be shown again.\n")
	return nil
}
