package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/sphr2k/forge/internal/forge"
	"github.com/sphr2k/forge/internal/forge/auditlog"
	"github.com/sphr2k/forge/internal/forge/githubapp"
)

// Set by release builds.
var (
	version        = "dev"
	sourceRevision = "unknown"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)
	// Both answers match internal/buildinfo of the platform module.
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("forge", version)
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--build-info" {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]string{
			"name": "forge", "version": version, "sourceRevision": sourceRevision,
		})
		return
	}
	if len(os.Args) > 1 {
		if len(os.Args) == 3 && os.Args[1] == "validate" {
			if err := forge.ValidatePolicyFile(os.Args[2]); err != nil {
				logger.Error("policy validation failed", "error", err)
				os.Exit(1)
			}
			logger.Info("policy validated", "file", os.Args[2])
			return
		}
		fmt.Fprintln(os.Stderr, "usage: forge [--version | --build-info | validate <policy-file>]")
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	policy := os.Getenv("POLICY_FILE")
	if policy == "" {
		logger.Error("POLICY_FILE is required")
		os.Exit(1)
	}
	var audit *auditlog.Loki
	if address := os.Getenv("AUDIT_LOKI_URL"); address != "" {
		user, token := os.Getenv("AUDIT_LOKI_USER"), os.Getenv("AUDIT_LOKI_TOKEN")
		if user == "" || token == "" {
			logger.Error("AUDIT_LOKI_URL needs AUDIT_LOKI_USER and AUDIT_LOKI_TOKEN")
			os.Exit(1)
		}
		audit = auditlog.Start(address, user, token, http.DefaultClient, logger)
		logger = slog.New(slog.NewJSONHandler(io.MultiWriter(os.Stdout, audit), nil))
		slog.SetDefault(logger)
	}
	auth, err := forge.NewAuth(ctx, policy)
	fatal(logger, "policy/oidc initialization", err)
	var upstream *forge.Upstream
	if auth.HasOCI() {
		upstream, err = forge.NewUpstream()
		fatal(logger, "upstream initialization", err)
	}
	publicURL := os.Getenv("PUBLIC_URL")
	if publicURL == "" {
		logger.Error("PUBLIC_URL is required")
		os.Exit(1)
	}
	if auth.HasSTS() && (os.Getenv("GITHUB_APP_ID") == "" || (os.Getenv("GITHUB_APP_PRIVATE_KEY") == "" && os.Getenv("GITHUB_APP_PRIVATE_KEY_B64") == "")) {
		logger.Error("STS issuer configured but GitHub App credentials are missing")
		os.Exit(1)
	}
	var issuer githubapp.Issuer
	if os.Getenv("GITHUB_APP_ID") != "" || os.Getenv("GITHUB_APP_PRIVATE_KEY") != "" || os.Getenv("GITHUB_APP_PRIVATE_KEY_B64") != "" {
		issuer, err = githubapp.NewFromEnvironment()
		fatal(logger, "GitHub App initialization", err)
	}
	sts := forge.NewSTSHandler(auth, issuer, maxConcurrent(), logger)
	fatal(logger, "Doppler initialization", sts.ConfigureDoppler())
	fatal(logger, "Oracle initialization", sts.ConfigureOracle())
	fatal(logger, "Cloudflare initialization", sts.ConfigureCloudflare(ctx))
	httpServer := &http.Server{
		Addr:              env("HTTP_LISTEN", "0.0.0.0:8080"),
		Handler:           forge.NewHTTPHandler(auth, upstream, sts, publicURL, logger),
		ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	errCh := make(chan error, 1)
	go func() { errCh <- httpServer.ListenAndServe() }()
	logger.Info("forge started", "http_addr", httpServer.Addr, "registry_proxy", upstream != nil, "audit_loki", audit != nil)
	select {
	case <-ctx.Done():
	case err := <-errCh:
		logger.Error("server stopped unexpectedly", "error", err)
		cancel()
	}
	stopCtx, stop := context.WithTimeout(context.Background(), 25*time.Second)
	defer stop()
	_ = httpServer.Shutdown(stopCtx)
	if audit != nil {
		audit.Close(stopCtx)
	}
	logger.Info("forge stopped")
}
func fatal(l *slog.Logger, msg string, err error) {
	if err != nil {
		l.Error(msg, "error", err)
		os.Exit(1)
	}
}
func env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
func maxConcurrent() int {
	n, err := strconv.Atoi(env("STS_MAX_CONCURRENT", "8"))
	if err != nil || n < 1 || n > 1024 {
		return 8
	}
	return n
}
