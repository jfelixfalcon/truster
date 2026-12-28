package server

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"truster/internal/crypto"
	"truster/internal/dnsbind"
	"truster/internal/store"
	"truster/internal/telemetry"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace"
)

const sessionCookieName = "truster_session"

// Config holds runtime server settings.
type Config struct {
	Version        string
	ServerURL      string
	TLSEnabled     bool
	TLSFingerprint string
	AgentsDir      string
	WebFS          fs.FS
	SecretBox      *crypto.SecretBox
	Telemetry      *telemetry.Provider
	OIDCHTTPClient *http.Client
}

// Server wires HTTP routes, auth, SSE events, store, OIDC, OTel, and manifest signing.
type Server struct {
	store      *store.Store
	signer     *crypto.Signer
	secretBox  *crypto.SecretBox
	telemetry  *telemetry.Provider
	dnsManager *dnsbind.Manager
	cfg        Config
	mux        *http.ServeMux

	sseMu      sync.RWMutex
	sseClients map[chan string]struct{}

	rateMu    sync.Mutex
	rateState map[string]*rateWindow
}

type rateWindow struct {
	count   int
	resetAt time.Time
}

// New constructs the HTTP server and registers all routes.
func New(st *store.Store, signer *crypto.Signer, cfg Config) *Server {
	box := cfg.SecretBox
	if box == nil {
		box, _ = crypto.NewEphemeralSecretBox()
	}
	s := &Server{
		store:      st,
		signer:     signer,
		secretBox:  box,
		telemetry:  cfg.Telemetry,
		dnsManager: dnsbind.NewManager(),
		cfg:        cfg,
		mux:        http.NewServeMux(),
		sseClients: make(map[chan string]struct{}),
		rateState:  make(map[string]*rateWindow),
	}
	s.registerRoutes()
	return s
}

func (s *Server) tracer() trace.Tracer {
	if s.telemetry != nil {
		return s.telemetry.Tracer()
	}
	return otel.Tracer(telemetry.InstrumentationScope)
}

func (s *Server) Handler() http.Handler {
	return telemetry.WrapHTTPHandler(s.securityHeaders(s.mux))
}

func (s *Server) registerRoutes() {
	// Health
	s.mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "ok",
			"version": s.cfg.Version,
		})
	})

	// Auth endpoints (public / session-based / OIDC)
	s.mux.HandleFunc("GET /api/v1/auth/status", s.handleAuthStatus)
	s.mux.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)
	s.mux.HandleFunc("POST /api/v1/auth/password", s.requireAdmin(s.handleChangePassword))
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.handleOIDCLogin)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.handleOIDCCallback)

	// Admin UI API endpoints
	s.mux.HandleFunc("GET /api/v1/dashboard", s.requireAdmin(s.handleDashboard))
	s.mux.HandleFunc("GET /api/v1/server/info", s.requireAdmin(s.handleServerInfo))
	s.mux.HandleFunc("PATCH /api/v1/server/settings", s.requireAdmin(s.handleUpdateSettings))
	s.mux.HandleFunc("GET /api/v1/oidc/config", s.requireAdmin(s.handleGetOIDCConfig))
	s.mux.HandleFunc("PUT /api/v1/oidc/config", s.requireAdmin(s.handleUpdateOIDCConfig))
	s.mux.HandleFunc("POST /api/v1/oidc/test", s.requireAdmin(s.handleTestOIDCDiscovery))
	s.mux.HandleFunc("GET /api/v1/audit", s.requireAdmin(s.handleAuditLogs))
	s.mux.HandleFunc("GET /api/v1/events", s.requireAdmin(s.handleSSE))

	// Certificates
	s.mux.HandleFunc("GET /api/v1/certificates", s.requireAdmin(s.handleListCertificates))
	s.mux.HandleFunc("POST /api/v1/certificates", s.requireAdmin(s.handleCreateCertificate))
	s.mux.HandleFunc("PATCH /api/v1/certificates/{id}", s.requireAdmin(s.handleUpdateCertificate))
	s.mux.HandleFunc("DELETE /api/v1/certificates/{id}", s.requireAdmin(s.handleDeleteCertificate))
	s.mux.HandleFunc("GET /api/v1/certificates/{id}/download", s.requireAdmin(s.handleDownloadCertificate))

	// BIND9 DNS Zones & Records
	s.mux.HandleFunc("GET /api/v1/dns/config", s.requireAdmin(s.handleGetDNSConfig))
	s.mux.HandleFunc("PUT /api/v1/dns/config", s.requireAdmin(s.handleUpdateDNSConfig))
	s.mux.HandleFunc("GET /api/v1/dns/status", s.requireAdmin(s.handleDNSStatus))
	s.mux.HandleFunc("POST /api/v1/dns/reload", s.requireAdmin(s.handleDNSReload))
	s.mux.HandleFunc("POST /api/v1/dns/lookup", s.requireAdmin(s.handleDNSLookup))
	s.mux.HandleFunc("GET /api/v1/dns/zones", s.requireAdmin(s.handleListDNSZones))
	s.mux.HandleFunc("POST /api/v1/dns/zones", s.requireAdmin(s.handleCreateDNSZone))
	s.mux.HandleFunc("GET /api/v1/dns/zones/{zone}", s.requireAdmin(s.handleGetDNSZone))
	s.mux.HandleFunc("PATCH /api/v1/dns/zones/{zone}", s.requireAdmin(s.handleUpdateDNSZone))
	s.mux.HandleFunc("PUT /api/v1/dns/zones/{zone}/raw", s.requireAdmin(s.handleSaveRawDNSZone))
	s.mux.HandleFunc("DELETE /api/v1/dns/zones/{zone}", s.requireAdmin(s.handleDeleteDNSZone))
	s.mux.HandleFunc("POST /api/v1/dns/zones/{zone}/reload", s.requireAdmin(s.handleReloadDNSZone))
	s.mux.HandleFunc("POST /api/v1/dns/zones/{zone}/records", s.requireAdmin(s.handleAddDNSRecord))
	s.mux.HandleFunc("PUT /api/v1/dns/zones/{zone}/records/{id}", s.requireAdmin(s.handleUpdateDNSRecord))
	s.mux.HandleFunc("DELETE /api/v1/dns/zones/{zone}/records/{id}", s.requireAdmin(s.handleDeleteDNSRecord))

	// Endpoints & Enrollment Tokens
	s.mux.HandleFunc("GET /api/v1/endpoints", s.requireAdmin(s.handleListEndpoints))
	s.mux.HandleFunc("GET /api/v1/endpoints/{id}", s.requireAdmin(s.handleGetEndpoint))
	s.mux.HandleFunc("POST /api/v1/endpoints", s.requireAdmin(s.handlePreRegisterEndpoint))
	s.mux.HandleFunc("PATCH /api/v1/endpoints/{id}", s.requireAdmin(s.handleUpdateEndpoint))
	s.mux.HandleFunc("DELETE /api/v1/endpoints/{id}", s.requireAdmin(s.handleDeleteEndpoint))

	s.mux.HandleFunc("GET /api/v1/enrollment-tokens", s.requireAdmin(s.handleListEnrollmentTokens))
	s.mux.HandleFunc("POST /api/v1/enrollment-tokens", s.requireAdmin(s.handleCreateEnrollmentToken))
	s.mux.HandleFunc("DELETE /api/v1/enrollment-tokens/{id}", s.requireAdmin(s.handleRevokeEnrollmentToken))

	// Agent API (enrollment token or per-device bearer token)
	s.mux.HandleFunc("POST /api/v1/agent/enroll", s.handleAgentEnroll)
	s.mux.HandleFunc("GET /api/v1/agent/manifest", s.handleAgentManifest)
	s.mux.HandleFunc("POST /api/v1/agent/report", s.handleAgentReport)

	// Bootstrap installer scripts & prebuilt agent binary downloads
	s.mux.HandleFunc("GET /install.sh", s.handleInstallScriptUnix)
	s.mux.HandleFunc("GET /install.ps1", s.handleInstallScriptWindows)
	s.mux.HandleFunc("GET /downloads/{filename}", s.handleDownloadAgent)

	// Embedded Web UI SPA
	if s.cfg.WebFS != nil {
		s.mux.Handle("/", s.spaHandler(s.cfg.WebFS))
	}
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/downloads/") && !strings.HasPrefix(r.URL.Path, "/install.") {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'")
		}
		if s.cfg.TLSEnabled {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

type adminHandler func(w http.ResponseWriter, r *http.Request, userID, username string)

func (s *Server) requireAdmin(fn adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(sessionCookieName)
		if err != nil || cookie.Value == "" {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		userID, username, err := s.store.ValidateSession(cookie.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
		fn(w, r, userID, username)
	}
}

// Broadcast notifies connected SSE browser tabs about state changes.
func (s *Server) Broadcast(eventType string) {
	s.sseMu.RLock()
	defer s.sseMu.RUnlock()
	for ch := range s.sseClients {
		select {
		case ch <- eventType:
		default:
		}
	}
}

func (s *Server) allowRate(key string, max int, window time.Duration) bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	now := time.Now()
	w, ok := s.rateState[key]
	if !ok || now.After(w.resetAt) {
		s.rateState[key] = &rateWindow{count: 1, resetAt: now.Add(window)}
		return true
	}
	if w.count >= max {
		return false
	}
	w.count++
	return true
}

func (s *Server) effectiveServerURL(r *http.Request) string {
	if saved, err := s.store.GetSetting("server_url"); err == nil && strings.TrimSpace(saved) != "" {
		return strings.TrimRight(strings.TrimSpace(saved), "/")
	}
	if strings.TrimSpace(s.cfg.ServerURL) != "" {
		return strings.TrimRight(strings.TrimSpace(s.cfg.ServerURL), "/")
	}
	scheme := "http"
	if s.cfg.TLSEnabled || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost:8443"
	}
	return fmt.Sprintf("%s://%s", scheme, host)
}

func (s *Server) spaHandler(webFS fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath == "" {
			cleanPath = "index.html"
		}
		f, err := webFS.Open(cleanPath)
		if err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		// SPA fallback to index.html for client-side routes
		indexBytes, err := fs.ReadFile(webFS, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(indexBytes)
	})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		log.Printf("writeJSON error: %v", err)
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20) // 2 MiB max
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	// Trust reverse-proxy client IP headers only when connected from local loopback.
	if host == "127.0.0.1" || host == "::1" {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if first, _, ok := strings.Cut(xff, ","); ok {
				return strings.TrimSpace(first)
			}
			return xff
		}
	}
	return host
}
