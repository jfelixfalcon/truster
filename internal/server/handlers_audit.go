package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"truster/internal/model"
)

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request, _, _ string) {
	summary, err := s.store.GetDashboardSummary()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load dashboard summary")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleServerInfo(w http.ResponseWriter, r *http.Request, _, _ string) {
	info := model.ServerInfo{
		Version:             s.cfg.Version,
		ServerURL:           s.effectiveServerURL(r),
		TLSEnabled:          s.cfg.TLSEnabled,
		TLSFingerprint:      s.cfg.TLSFingerprint,
		ManifestPublicKey:   s.signer.PublicKeyBase64(),
		ManifestKeyID:       s.signer.KeyID,
		PollIntervalSeconds: s.store.GetPollIntervalSeconds(),
		AvailableAgents:     s.listAvailableAgents(),
	}
	if s.telemetry != nil {
		info.OTelEnabled = s.telemetry.Status.Enabled
		info.OTelServiceName = s.telemetry.Status.ServiceName
		info.OTelEndpoint = s.telemetry.Status.Endpoint
		info.OTelProtocol = s.telemetry.Status.Protocol
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, _, username string) {
	var req struct {
		PollIntervalSeconds *int    `json:"poll_interval_seconds"`
		ServerURL           *string `json:"server_url"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	changes := make([]string, 0)
	if req.PollIntervalSeconds != nil {
		if *req.PollIntervalSeconds < 10 || *req.PollIntervalSeconds > 3600 {
			writeError(w, http.StatusBadRequest, "poll_interval_seconds must be between 10 and 3600")
			return
		}
		if err := s.store.SetSetting("poll_interval_seconds", strconv.Itoa(*req.PollIntervalSeconds)); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to save poll interval")
			return
		}
		changes = append(changes, fmt.Sprintf("poll_interval=%ds", *req.PollIntervalSeconds))
	}
	if req.ServerURL != nil {
		clean := strings.TrimRight(strings.TrimSpace(*req.ServerURL), "/")
		if clean != "" && !strings.HasPrefix(clean, "http://") && !strings.HasPrefix(clean, "https://") {
			writeError(w, http.StatusBadRequest, "server_url must start with http:// or https://")
			return
		}
		if err := s.store.SetSetting("server_url", clean); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to save server URL")
			return
		}
		changes = append(changes, fmt.Sprintf("server_url=%s", clean))
	}

	if len(changes) > 0 {
		s.store.LogAudit(username, "settings.updated", "server", "settings", "Server Settings",
			strings.Join(changes, ", "), clientIP(r))
		s.Broadcast("settings_changed")
	}

	s.handleServerInfo(w, r, "", username)
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request, _, _ string) {
	limit := 100
	if l := r.URL.Query().Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 {
			limit = parsed
		}
	}
	events, err := s.store.ListAuditLogs(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request, _, _ string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := make(chan string, 16)
	s.sseMu.Lock()
	s.sseClients[ch] = struct{}{}
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, ch)
		s.sseMu.Unlock()
	}()

	fmt.Fprintf(w, "event: connected\ndata: ok\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			fmt.Fprintf(w, "event: update\ndata: %s\n\n", ev)
			flusher.Flush()
		case <-keepalive.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
