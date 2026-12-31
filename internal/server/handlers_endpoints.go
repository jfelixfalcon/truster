package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"truster/internal/store"
)

func (s *Server) handleListEndpoints(w http.ResponseWriter, r *http.Request, _, _ string) {
	eps, err := s.store.ListEndpoints()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list endpoints")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"endpoints": eps})
}

func (s *Server) handleGetEndpoint(w http.ResponseWriter, r *http.Request, _, _ string) {
	id := r.PathValue("id")
	ep, err := s.store.GetEndpoint(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to fetch endpoint")
		return
	}
	writeJSON(w, http.StatusOK, ep)
}

// handlePreRegisterEndpoint lets an admin add an endpoint in the UI and immediately receive
// an enrollment token + OS-specific install commands bound to that endpoint.
func (s *Server) handlePreRegisterEndpoint(w http.ResponseWriter, r *http.Request, _, username string) {
	var req struct {
		Name     string   `json:"name"`
		Tags     []string `json:"tags"`
		TTLHours int      `json:"ttl_hours"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "endpoint name is required")
		return
	}
	ep, err := s.store.PreRegisterEndpoint(req.Name, req.Tags)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ttlHours := req.TTLHours
	if ttlHours <= 0 {
		ttlHours = 24
	}
	tokMeta, rawTok, err := s.store.CreateEnrollmentToken("Enroll "+ep.Name, ep.ID, ep.Tags, time.Duration(ttlHours)*time.Hour, 1, username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "endpoint created, but failed to generate enrollment token")
		return
	}

	s.store.LogAudit(username, "endpoint.created", "endpoint", ep.ID, ep.Name,
		fmt.Sprintf("Pre-registered endpoint with tags=%v", ep.Tags), clientIP(r))
	s.Broadcast("endpoints_changed")

	serverURL := s.effectiveServerURL(r)
	writeJSON(w, http.StatusCreated, map[string]any{
		"endpoint":         ep,
		"enrollment_token": tokMeta,
		"raw_token":        rawTok,
		"commands":         s.buildInstallCommands(serverURL, rawTok, ep.Name),
	})
}

func (s *Server) handleUpdateEndpoint(w http.ResponseWriter, r *http.Request, _, username string) {
	id := r.PathValue("id")
	var req struct {
		Name *string   `json:"name"`
		Tags *[]string `json:"tags"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	ep, err := s.store.UpdateEndpointMeta(id, req.Name, req.Tags)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update endpoint")
		return
	}

	s.store.LogAudit(username, "endpoint.updated", "endpoint", ep.ID, ep.Name,
		fmt.Sprintf("Updated tags=%v", ep.Tags), clientIP(r))
	s.Broadcast("endpoints_changed")
	writeJSON(w, http.StatusOK, ep)
}

func (s *Server) handleDeleteEndpoint(w http.ResponseWriter, r *http.Request, _, username string) {
	id := r.PathValue("id")
	ep, err := s.store.DeleteEndpoint(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete endpoint")
		return
	}

	s.store.LogAudit(username, "endpoint.deleted", "endpoint", ep.ID, ep.Name,
		"Removed endpoint and invalidated its device token", clientIP(r))
	s.Broadcast("endpoints_changed")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleListEnrollmentTokens(w http.ResponseWriter, r *http.Request, _, _ string) {
	tokens, err := s.store.ListEnrollmentTokens()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list enrollment tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request, _, username string) {
	var req struct {
		Label      string   `json:"label"`
		EndpointID string   `json:"endpoint_id"`
		Tags       []string `json:"tags"`
		TTLHours   int      `json:"ttl_hours"`
		MaxUses    int      `json:"max_uses"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	if req.TTLHours <= 0 {
		req.TTLHours = 24
	}
	if req.MaxUses < 0 {
		req.MaxUses = 1
	}

	tokMeta, rawTok, err := s.store.CreateEnrollmentToken(
		strings.TrimSpace(req.Label),
		strings.TrimSpace(req.EndpointID),
		req.Tags,
		time.Duration(req.TTLHours)*time.Hour,
		req.MaxUses,
		username,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create enrollment token")
		return
	}

	s.store.LogAudit(username, "token.created", "enrollment_token", tokMeta.ID, tokMeta.Label,
		fmt.Sprintf("max_uses=%d ttl=%dh tags=%v", tokMeta.MaxUses, req.TTLHours, tokMeta.Tags), clientIP(r))

	serverURL := s.effectiveServerURL(r)
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":     tokMeta,
		"raw_token": rawTok,
		"commands":  s.buildInstallCommands(serverURL, rawTok, ""),
	})
}

func (s *Server) handleRevokeEnrollmentToken(w http.ResponseWriter, r *http.Request, _, username string) {
	id := r.PathValue("id")
	if err := s.store.RevokeEnrollmentToken(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "token not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to revoke token")
		return
	}
	s.store.LogAudit(username, "token.revoked", "enrollment_token", id, id, "Enrollment token revoked", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) buildInstallCommands(serverURL, rawToken, endpointName string) map[string]string {
	curlFlags := "-fsSL"
	pinArg := ""
	psPinArg := ""
	if s.cfg.TLSEnabled && s.cfg.TLSFingerprint != "" {
		curlFlags = "-fsSLk" // bootstrap script download; agent binary verifies exact TLS pin & Ed25519 signature
		pinArg = fmt.Sprintf(" --tls-pin %s", s.cfg.TLSFingerprint)
		psPinArg = fmt.Sprintf(" -TlsPin '%s'", s.cfg.TLSFingerprint)
	}
	nameArg := ""
	psNameArg := ""
	if endpointName != "" {
		safe := strings.ReplaceAll(endpointName, "'", "")
		nameArg = fmt.Sprintf(" --name '%s'", safe)
		psNameArg = fmt.Sprintf(" -Name '%s'", safe)
	}

	unixCmd := fmt.Sprintf("curl %s %s/install.sh | sudo sh -s -- --server %s --token %s%s%s",
		curlFlags, serverURL, serverURL, rawToken, pinArg, nameArg)

	var winCmd string
	if s.cfg.TLSEnabled {
		winCmd = fmt.Sprintf(
			"powershell -ExecutionPolicy Bypass -Command \"[Net.ServicePointManager]::ServerCertificateValidationCallback = {$true}; iex ((New-Object Net.WebClient).DownloadString('%s/install.ps1')); Install-TrusterAgent -Server '%s' -Token '%s'%s%s\"",
			serverURL, serverURL, rawToken, psPinArg, psNameArg,
		)
	} else {
		winCmd = fmt.Sprintf(
			"powershell -ExecutionPolicy Bypass -Command \"iex (irm '%s/install.ps1'); Install-TrusterAgent -Server '%s' -Token '%s'%s\"",
			serverURL, serverURL, rawToken, psNameArg,
		)
	}

	manualCmd := fmt.Sprintf("truster-agent enroll --server %s --token %s%s%s", serverURL, rawToken, pinArg, nameArg)

	androidParams := url.Values{}
	androidParams.Set("server", serverURL)
	androidParams.Set("token", rawToken)
	if s.cfg.TLSEnabled && s.cfg.TLSFingerprint != "" {
		androidParams.Set("pin", s.cfg.TLSFingerprint)
	}
	if endpointName != "" {
		androidParams.Set("name", endpointName)
	}
	androidURI := "truster://enroll?" + androidParams.Encode()
	androidAPKURL := strings.TrimRight(serverURL, "/") + "/downloads/truster-android.apk"

	return map[string]string{
		"unix":            unixCmd,
		"windows":         winCmd,
		"manual":          manualCmd,
		"android":         androidURI,
		"android_apk_url": androidAPKURL,
	}
}
