package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"truster/internal/auth"
	"truster/internal/certutil"
	"truster/internal/crypto"
	"truster/internal/dnsbind"
	"truster/internal/model"
	"truster/internal/server"
	"truster/internal/store"
	"truster/internal/telemetry"
	"truster/web"
)

var Version = "0.1.0"

func main() {
	listenAddr := flag.String("listen", envOr("TRUSTER_LISTEN", ":8443"), "HTTP/HTTPS listen address")
	dataDir := flag.String("data-dir", envOr("TRUSTER_DATA_DIR", "./data"), "Directory for SQLite DB, signing key, and TLS certs")
	agentsDir := flag.String("agents-dir", envOr("TRUSTER_AGENTS_DIR", "./dist/agents"), "Directory containing prebuilt truster-agent binaries")
	serverURL := flag.String("server-url", envOr("TRUSTER_SERVER_URL", ""), "Public URL advertised to agents (e.g. https://truster.example.com)")
	tlsCert := flag.String("tls-cert", envOr("TRUSTER_TLS_CERT", ""), "Path to custom TLS certificate PEM (auto-generated if omitted)")
	tlsKey := flag.String("tls-key", envOr("TRUSTER_TLS_KEY", ""), "Path to custom TLS private key PEM (auto-generated if omitted)")
	tlsHosts := flag.String("tls-hosts", envOr("TRUSTER_TLS_HOSTS", ""), "Comma-separated extra IPs/hostnames for auto-generated TLS cert SANs")
	insecureHTTP := flag.Bool("insecure-http", envBool("TRUSTER_INSECURE_HTTP", false), "Disable built-in TLS (use only behind a TLS reverse proxy)")
	otelEndpoint := flag.String("otel-endpoint", envOr("TRUSTER_OTEL_ENDPOINT", ""), "OpenTelemetry OTLP/HTTP endpoint (also honors OTEL_EXPORTER_OTLP_ENDPOINT)")
	otelInsecure := flag.Bool("otel-insecure", envBool("TRUSTER_OTEL_INSECURE", false), "Use plain HTTP for OTLP endpoint")
	otelServiceName := flag.String("otel-service-name", envOr("OTEL_SERVICE_NAME", "truster-server"), "OpenTelemetry service.name attribute")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("create data dir: %v", err)
	}

	st, err := store.Open(filepath.Join(*dataDir, "truster.db"))
	if err != nil {
		log.Fatalf("open database: %v", err)
	}
	defer st.Close()

	secretBox, err := crypto.LoadOrCreateSecretBox(filepath.Join(*dataDir, "secrets.key"))
	if err != nil {
		log.Fatalf("load secrets encryption key: %v", err)
	}

	// Optional non-interactive OIDC & DNS bootstrap via environment variables.
	bootstrapOIDCFromEnv(st, secretBox)
	bootstrapDNSFromEnv(st)

	// Optional non-interactive admin bootstrap via environment variable.
	if bootPass := os.Getenv("TRUSTER_ADMIN_PASSWORD"); bootPass != "" {
		hasUsers, err := st.HasUsers()
		if err == nil && !hasUsers {
			bootUser := envOr("TRUSTER_ADMIN_USER", "admin")
			if _, err := st.CreateUser(bootUser, bootPass); err != nil {
				log.Printf("warning: failed to bootstrap admin user: %v", err)
			} else {
				log.Printf("Bootstrapped initial administrator user %q from environment", bootUser)
			}
		}
	}

	signer, err := crypto.LoadOrCreateSigner(filepath.Join(*dataDir, "manifest_signing.key"))
	if err != nil {
		log.Fatalf("load manifest signer: %v", err)
	}

	tel, err := telemetry.Init(context.Background(), telemetry.Config{
		ServiceName: *otelServiceName,
		Version:     Version,
		Endpoint:    *otelEndpoint,
		Insecure:    *otelInsecure,
	})
	if err != nil {
		log.Fatalf("initialize OpenTelemetry: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tel.Shutdown(ctx)
	}()
	if err := tel.RegisterFleetGauges(st.GetDashboardSummary); err != nil {
		log.Printf("warning: register OTel fleet gauges: %v", err)
	}

	var tlsFP string
	certPath := *tlsCert
	keyPath := *tlsKey
	if !*insecureHTTP {
		if certPath == "" {
			certPath = filepath.Join(*dataDir, "tls", "server.crt")
		}
		if keyPath == "" {
			keyPath = filepath.Join(*dataDir, "tls", "server.key")
		}
		var extras []string
		for _, h := range strings.Split(*tlsHosts, ",") {
			if t := strings.TrimSpace(h); t != "" {
				extras = append(extras, t)
			}
		}
		tlsFP, err = certutil.EnsureServerTLS(certPath, keyPath, extras)
		if err != nil {
			log.Fatalf("ensure server TLS certificate: %v", err)
		}
	}

	webFS, err := web.Assets()
	if err != nil {
		log.Fatalf("load embedded web assets: %v", err)
	}

	srv := server.New(st, signer, server.Config{
		Version:        Version,
		ServerURL:      *serverURL,
		TLSEnabled:     !*insecureHTTP,
		TLSFingerprint: tlsFP,
		AgentsDir:      *agentsDir,
		WebFS:          webFS,
		SecretBox:      secretBox,
		Telemetry:      tel,
	})

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0, // required for SSE streams
		IdleTimeout:       120 * time.Second,
	}

	if !*insecureHTTP {
		httpSrv.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("Truster Server v%s listening on %s (TLS=%v, OTel=%v)", Version, *listenAddr, !*insecureHTTP, tel.Status.Enabled)
		log.Printf("Manifest Ed25519 Key ID: %s", signer.KeyID)
		if tel.Status.Enabled {
			log.Printf("OpenTelemetry OTLP/HTTP exporting to %s (service=%s)", tel.Status.Endpoint, tel.Status.ServiceName)
		}
		if !*insecureHTTP {
			log.Printf("Server TLS SHA-256 Pin: %s", tlsFP)
			errCh <- httpSrv.ListenAndServeTLS(certPath, keyPath)
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("Received signal %v, shutting down...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("server error: %v", err)
		}
	}
}

func bootstrapOIDCFromEnv(st *store.Store, box *crypto.SecretBox) {
	if !envBool("TRUSTER_OIDC_ENABLED", false) {
		return
	}
	cfg := auth.NormalizeOIDCConfig(model.OIDCConfig{
		Enabled:           true,
		ProviderName:      envOr("TRUSTER_OIDC_PROVIDER_NAME", "Google"),
		IssuerURL:         envOr("TRUSTER_OIDC_ISSUER_URL", auth.GoogleIssuerURL),
		ClientID:          os.Getenv("TRUSTER_OIDC_CLIENT_ID"),
		ClientSecret:      os.Getenv("TRUSTER_OIDC_CLIENT_SECRET"),
		RedirectURL:       os.Getenv("TRUSTER_OIDC_REDIRECT_URL"),
		Scopes:            splitCSV(os.Getenv("TRUSTER_OIDC_SCOPES")),
		AllowedEmails:     splitCSV(os.Getenv("TRUSTER_OIDC_ALLOWED_EMAILS")),
		AllowedDomains:    splitCSV(os.Getenv("TRUSTER_OIDC_ALLOWED_DOMAINS")),
		DisableLocalLogin: envBool("TRUSTER_OIDC_DISABLE_LOCAL_LOGIN", false),
	})
	if err := auth.ValidateOIDCConfig(cfg); err != nil {
		log.Printf("warning: ignoring invalid TRUSTER_OIDC_* env config: %v", err)
		return
	}
	if err := st.SaveOIDCConfig(cfg, box); err != nil {
		log.Printf("warning: failed to persist TRUSTER_OIDC_* config: %v", err)
		return
	}
	log.Printf("Configured OIDC provider %q (%s) from environment", cfg.ProviderName, cfg.IssuerURL)
}

func bootstrapDNSFromEnv(st *store.Store) {
	hasEnv := os.Getenv("TRUSTER_DNS_ENABLED") != "" ||
		os.Getenv("TRUSTER_DNS_SERVER_HOST") != "" ||
		os.Getenv("TRUSTER_DNS_NAMED_CONF") != "" ||
		os.Getenv("TRUSTER_DNS_ZONES_DIR") != "" ||
		os.Getenv("TRUSTER_DNS_DEFAULT_NS") != "" ||
		os.Getenv("TRUSTER_DNS_DEFAULT_EMAIL") != ""
	if !hasEnv {
		return
	}
	existing, err := st.LoadDNSConfig(dnsbind.DefaultConfig())
	if err != nil {
		existing = dnsbind.DefaultConfig()
	}
	if os.Getenv("TRUSTER_DNS_ENABLED") != "" {
		existing.Enabled = envBool("TRUSTER_DNS_ENABLED", existing.Enabled)
	}
	if v := strings.TrimSpace(os.Getenv("TRUSTER_DNS_SERVER_HOST")); v != "" {
		existing.ServerHost = v
	}
	if v := strings.TrimSpace(os.Getenv("TRUSTER_DNS_NAMED_CONF")); v != "" {
		existing.NamedConfPath = v
	}
	if v := strings.TrimSpace(os.Getenv("TRUSTER_DNS_ZONES_DIR")); v != "" {
		existing.ZonesDir = v
	}
	if v := strings.TrimSpace(os.Getenv("TRUSTER_DNS_DEFAULT_NS")); v != "" {
		existing.DefaultPrimaryNS = v
	}
	if v := strings.TrimSpace(os.Getenv("TRUSTER_DNS_DEFAULT_EMAIL")); v != "" {
		existing.DefaultAdminEmail = v
	}
	if v := strings.TrimSpace(os.Getenv("TRUSTER_DNS_DEFAULT_TTL")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			existing.DefaultTTL = n
		}
	}
	cfg := dnsbind.NormalizeConfig(existing)
	if err := dnsbind.ValidateConfig(cfg); err != nil {
		log.Printf("warning: ignoring invalid TRUSTER_DNS_* env config: %v", err)
		return
	}
	if err := st.SaveDNSConfig(cfg); err != nil {
		log.Printf("warning: failed to persist TRUSTER_DNS_* config: %v", err)
		return
	}
	log.Printf("Configured BIND9 DNS manager (host=%s, conf=%s, zones=%s) from environment",
		cfg.ServerHost, cfg.NamedConfPath, cfg.ZonesDir)
}

func splitCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "1" || v == "true" || v == "yes" {
		return true
	}
	if v == "0" || v == "false" || v == "no" {
		return false
	}
	return fallback
}
