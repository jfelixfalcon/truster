package server

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"truster/internal/certutil"
	"truster/internal/model"
	"truster/internal/store"
)

func (s *Server) handleListCertificates(w http.ResponseWriter, r *http.Request, _, _ string) {
	certs, err := s.store.ListCertificates()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load certificates")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": certs})
}

func (s *Server) handleCreateCertificate(w http.ResponseWriter, r *http.Request, _, username string) {
	var rawCert []byte
	var name, description string
	var targetTags []string
	enabled := true

	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
		if err := r.ParseMultipartForm(2 << 20); err != nil {
			writeError(w, http.StatusBadRequest, "invalid multipart upload")
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			writeError(w, http.StatusBadRequest, "missing certificate file field")
			return
		}
		defer file.Close()
		rawCert, err = io.ReadAll(io.LimitReader(file, 1<<20))
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read uploaded file")
			return
		}
		name = strings.TrimSpace(r.FormValue("name"))
		if name == "" && header != nil {
			name = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(header.Filename, ".pem"), ".crt"), ".cer")
		}
		description = strings.TrimSpace(r.FormValue("description"))
		if rawTags := strings.TrimSpace(r.FormValue("target_tags")); rawTags != "" {
			for _, t := range strings.Split(rawTags, ",") {
				if trimmed := strings.TrimSpace(t); trimmed != "" {
					targetTags = append(targetTags, trimmed)
				}
			}
		}
		if r.FormValue("enabled") == "false" {
			enabled = false
		}
	} else {
		var req struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			PEM         string   `json:"pem"`
			Enabled     *bool    `json:"enabled"`
			TargetTags  []string `json:"target_tags"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		rawCert = []byte(req.PEM)
		name = strings.TrimSpace(req.Name)
		description = strings.TrimSpace(req.Description)
		targetTags = req.TargetTags
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
	}

	parsed, err := certutil.ParseCertificate(rawCert)
	if err != nil {
		if errors.Is(err, certutil.ErrPrivateKeyRejected) {
			if s.telemetry != nil && s.telemetry.CertChanges != nil {
				s.telemetry.CertChanges.Add(r.Context(), 1, metric.WithAttributes(attribute.String("action", "rejected_private_key")))
			}
			s.store.LogAudit(username, "cert.upload_rejected", "certificate", "", name, "Rejected upload containing private key material", clientIP(r))
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if name == "" {
		if parsed.CommonName != "" {
			name = parsed.CommonName
		} else {
			name = "cert-" + parsed.SHA256[:12]
		}
	}

	cert := &model.Certificate{
		Name:        name,
		Description: description,
		PEM:         parsed.PEM,
		SHA256:      parsed.SHA256,
		SHA1:        parsed.SHA1,
		Subject:     parsed.Subject,
		Issuer:      parsed.Issuer,
		Serial:      parsed.Serial,
		NotBefore:   parsed.NotBefore,
		NotAfter:    parsed.NotAfter,
		IsCA:        parsed.IsCA,
		DNSNames:    parsed.DNSNames,
		IPAddresses: parsed.IPAddresses,
		KeyAlgo:     parsed.KeyAlgo,
		Enabled:     enabled,
		TargetTags:  targetTags,
	}

	if err := s.store.CreateCertificate(cert); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "a certificate with this SHA-256 fingerprint is already managed")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to store certificate")
		return
	}

	if s.telemetry != nil && s.telemetry.CertChanges != nil {
		s.telemetry.CertChanges.Add(r.Context(), 1, metric.WithAttributes(attribute.String("action", "created")))
	}
	s.store.LogAudit(username, "cert.created", "certificate", cert.ID, cert.Name,
		fmt.Sprintf("Added cert SHA256=%s IsCA=%v", cert.SHA256[:16], cert.IsCA), clientIP(r))
	s.Broadcast("certificates_changed")
	writeJSON(w, http.StatusCreated, cert)
}

func (s *Server) handleUpdateCertificate(w http.ResponseWriter, r *http.Request, _, username string) {
	id := r.PathValue("id")
	var req struct {
		Name        *string   `json:"name"`
		Description *string   `json:"description"`
		Enabled     *bool     `json:"enabled"`
		TargetTags  *[]string `json:"target_tags"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}

	cert, err := s.store.UpdateCertificate(id, req.Name, req.Description, req.Enabled, req.TargetTags)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "certificate not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update certificate")
		return
	}

	s.store.LogAudit(username, "cert.updated", "certificate", cert.ID, cert.Name,
		fmt.Sprintf("Updated enabled=%v target_tags=%v", cert.Enabled, cert.TargetTags), clientIP(r))
	s.Broadcast("certificates_changed")
	writeJSON(w, http.StatusOK, cert)
}

func (s *Server) handleDeleteCertificate(w http.ResponseWriter, r *http.Request, _, username string) {
	id := r.PathValue("id")
	cert, err := s.store.DeleteCertificate(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "certificate not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete certificate")
		return
	}

	if s.telemetry != nil && s.telemetry.CertChanges != nil {
		s.telemetry.CertChanges.Add(r.Context(), 1, metric.WithAttributes(attribute.String("action", "deleted")))
	}
	s.store.LogAudit(username, "cert.deleted", "certificate", cert.ID, cert.Name,
		fmt.Sprintf("Removed cert SHA256=%s from desired trust store", cert.SHA256[:16]), clientIP(r))
	s.Broadcast("certificates_changed")
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleDownloadCertificate(w http.ResponseWriter, r *http.Request, _, _ string) {
	id := r.PathValue("id")
	cert, err := s.store.GetCertificate(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "certificate not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to fetch certificate")
		return
	}
	safeName := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, cert.Name)
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.crt"`, safeName))
	_, _ = w.Write([]byte(cert.PEM))
}
