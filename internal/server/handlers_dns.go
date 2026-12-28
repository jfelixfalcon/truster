package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"truster/internal/dnsbind"
	"truster/internal/model"
)

func (s *Server) loadDNSConfig() model.DNSConfig {
	cfg, err := s.store.LoadDNSConfig(dnsbind.DefaultConfig())
	if err != nil {
		return dnsbind.DefaultConfig()
	}
	return dnsbind.NormalizeConfig(cfg)
}

func (s *Server) handleGetDNSConfig(w http.ResponseWriter, r *http.Request, _, _ string) {
	writeJSON(w, http.StatusOK, s.loadDNSConfig())
}

func (s *Server) handleUpdateDNSConfig(w http.ResponseWriter, r *http.Request, _, username string) {
	var req model.DNSConfig
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	req = dnsbind.NormalizeConfig(req)
	if err := dnsbind.ValidateConfig(req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.SaveDNSConfig(req); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to save DNS configuration")
		return
	}
	s.store.LogAudit(username, "dns.config_updated", "dns", "config", req.ServerHost,
		fmt.Sprintf("enabled=%v conf=%s zones_dir=%s", req.Enabled, req.NamedConfPath, req.ZonesDir),
		clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusOK, req)
}

func (s *Server) handleDNSStatus(w http.ResponseWriter, r *http.Request, _, _ string) {
	cfg := s.loadDNSConfig()
	status := s.dnsManager.GetStatus(r.Context(), cfg)
	writeJSON(w, http.StatusOK, status)
}

func (s *Server) handleDNSReload(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	out, err := s.dnsManager.ReloadAll(r.Context(), cfg)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.store.LogAudit(username, "dns.reloaded", "dns", "bind9", cfg.ServerHost, out, clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "reloaded",
		"output": out,
	})
}

func (s *Server) handleListDNSZones(w http.ResponseWriter, r *http.Request, _, _ string) {
	cfg := s.loadDNSConfig()
	zones, err := s.dnsManager.ListZones(cfg)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"zones": zones})
}

func (s *Server) handleGetDNSZone(w http.ResponseWriter, r *http.Request, _, _ string) {
	cfg := s.loadDNSConfig()
	zoneName := r.PathValue("zone")
	detail, err := s.dnsManager.GetZone(cfg, zoneName)
	if err != nil {
		writeDNSError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleCreateDNSZone(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	var req model.CreateDNSZoneRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	detail, err := s.dnsManager.CreateZone(r.Context(), cfg, req)
	if err != nil {
		writeDNSError(w, err)
		return
	}
	s.store.LogAudit(username, "dns.zone_created", "dns_zone", detail.Name, detail.Name,
		fmt.Sprintf("file=%s ttl=%d", detail.File, detail.DefaultTTL), clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusCreated, detail)
}

func (s *Server) handleUpdateDNSZone(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	zoneName := r.PathValue("zone")
	var req model.UpdateDNSZoneRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	detail, err := s.dnsManager.UpdateZone(r.Context(), cfg, zoneName, req)
	if err != nil {
		writeDNSError(w, err)
		return
	}
	var serial uint32
	if detail.SOA != nil {
		serial = detail.SOA.Serial
	}
	s.store.LogAudit(username, "dns.zone_updated", "dns_zone", detail.Name, detail.Name,
		fmt.Sprintf("ttl=%d serial=%d", detail.DefaultTTL, serial), clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleSaveRawDNSZone(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	zoneName := r.PathValue("zone")
	var req struct {
		RawContent     string `json:"raw_content"`
		AutoBumpSerial *bool  `json:"auto_bump_serial"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	autoBump := true
	if req.AutoBumpSerial != nil {
		autoBump = *req.AutoBumpSerial
	}
	detail, err := s.dnsManager.SaveRawZone(r.Context(), cfg, zoneName, req.RawContent, autoBump)
	if err != nil {
		writeDNSError(w, err)
		return
	}
	var serial uint32
	if detail.SOA != nil {
		serial = detail.SOA.Serial
	}
	s.store.LogAudit(username, "dns.zone_raw_updated", "dns_zone", detail.Name, detail.Name,
		fmt.Sprintf("records=%d serial=%d auto_bump=%v", detail.RecordCount, serial, autoBump), clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleDeleteDNSZone(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	zoneName := r.PathValue("zone")
	deleteFile := strings.EqualFold(r.URL.Query().Get("delete_file"), "true") || r.URL.Query().Get("delete_file") == "1"
	if err := s.dnsManager.DeleteZone(r.Context(), cfg, zoneName, deleteFile); err != nil {
		writeDNSError(w, err)
		return
	}
	s.store.LogAudit(username, "dns.zone_deleted", "dns_zone", zoneName, zoneName,
		fmt.Sprintf("delete_file=%v", deleteFile), clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleReloadDNSZone(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	zoneName := r.PathValue("zone")
	out, err := s.dnsManager.ReloadZone(r.Context(), cfg, zoneName)
	if err != nil {
		writeDNSError(w, err)
		return
	}
	s.store.LogAudit(username, "dns.zone_reloaded", "dns_zone", zoneName, zoneName, out, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "reloaded",
		"output": out,
	})
}

func (s *Server) handleAddDNSRecord(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	zoneName := r.PathValue("zone")
	var req model.DNSRecordInput
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	detail, created, ptrNote, err := s.dnsManager.AddRecord(r.Context(), cfg, zoneName, req)
	if err != nil {
		writeDNSError(w, err)
		return
	}
	details := fmt.Sprintf("%s %s %s", created.Name, created.Type, created.Value)
	if ptrNote != "" {
		details += " (" + ptrNote + ")"
	}
	s.store.LogAudit(username, "dns.record_created", "dns_record", created.ID, detail.Name, details, clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusCreated, map[string]any{
		"zone":     detail,
		"record":   created,
		"ptr_note": ptrNote,
	})
}

func (s *Server) handleUpdateDNSRecord(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	zoneName := r.PathValue("zone")
	recordID := r.PathValue("id")
	var req model.DNSRecordInput
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	detail, updated, err := s.dnsManager.UpdateRecord(r.Context(), cfg, zoneName, recordID, req)
	if err != nil {
		writeDNSError(w, err)
		return
	}
	s.store.LogAudit(username, "dns.record_updated", "dns_record", updated.ID, detail.Name,
		fmt.Sprintf("%s %s %s", updated.Name, updated.Type, updated.Value), clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusOK, map[string]any{
		"zone":   detail,
		"record": updated,
	})
}

func (s *Server) handleDeleteDNSRecord(w http.ResponseWriter, r *http.Request, _, username string) {
	cfg := s.loadDNSConfig()
	if !cfg.Enabled {
		writeError(w, http.StatusBadRequest, "DNS management is disabled in settings")
		return
	}
	zoneName := r.PathValue("zone")
	recordID := r.PathValue("id")
	detail, removed, err := s.dnsManager.DeleteRecord(r.Context(), cfg, zoneName, recordID)
	if err != nil {
		writeDNSError(w, err)
		return
	}
	s.store.LogAudit(username, "dns.record_deleted", "dns_record", removed.ID, detail.Name,
		fmt.Sprintf("%s %s %s", removed.Name, removed.Type, removed.Value), clientIP(r))
	s.Broadcast("dns_changed")
	writeJSON(w, http.StatusOK, map[string]any{
		"zone":   detail,
		"record": removed,
	})
}

func (s *Server) handleDNSLookup(w http.ResponseWriter, r *http.Request, _, _ string) {
	cfg := s.loadDNSConfig()
	var req model.DNSLookupRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	res, err := s.dnsManager.Lookup(r.Context(), cfg, req)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func writeDNSError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, dnsbind.ErrZoneNotFound), errors.Is(err, dnsbind.ErrRecordNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, dnsbind.ErrZoneExists):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, dnsbind.ErrZoneReadOnly):
		writeError(w, http.StatusForbidden, err.Error())
	default:
		msg := err.Error()
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "invalid") ||
			strings.Contains(lower, "required") ||
			strings.Contains(lower, "conflicts") ||
			strings.Contains(lower, "already exists") ||
			strings.Contains(lower, "cannot be placed") ||
			strings.Contains(lower, "must be between") ||
			strings.Contains(lower, "must reside") ||
			strings.Contains(lower, "syntax error") ||
			strings.Contains(lower, "named-checkzone") ||
			strings.Contains(lower, "named-checkconf") {
			writeError(w, http.StatusBadRequest, msg)
			return
		}
		writeError(w, http.StatusInternalServerError, msg)
	}
}
