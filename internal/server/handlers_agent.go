package server

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"truster/internal/model"
	"truster/internal/store"
)

func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	ctx, span := s.tracer().Start(r.Context(), "truster.agent.enroll")
	defer span.End()

	ip := clientIP(r)
	if !s.allowRate("enroll:"+ip, 20, 5*time.Minute) {
		writeError(w, http.StatusTooManyRequests, "too many enrollment attempts")
		return
	}

	var req model.EnrollRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid enrollment payload")
		return
	}
	if strings.TrimSpace(req.Token) == "" {
		writeError(w, http.StatusBadRequest, "enrollment token is required")
		return
	}

	ep, deviceToken, err := s.store.ConsumeEnrollmentAndRegister(req, ip)
	if err != nil {
		if s.telemetry != nil && s.telemetry.EnrollCount != nil {
			s.telemetry.EnrollCount.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", "failure")))
		}
		s.store.LogAudit("agent", "agent.enroll_failed", "endpoint", "", req.Hostname, err.Error(), ip)
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	span.SetAttributes(
		attribute.String("truster.endpoint.id", ep.ID),
		attribute.String("truster.endpoint.os", ep.OS),
		attribute.String("truster.endpoint.arch", ep.Arch),
	)
	if s.telemetry != nil && s.telemetry.EnrollCount != nil {
		s.telemetry.EnrollCount.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", "success")))
	}

	s.store.LogAudit("agent:"+ep.Name, "agent.enrolled", "endpoint", ep.ID, ep.Name,
		fmt.Sprintf("Enrolled %s/%s (%s) agent=%s", ep.OS, ep.Arch, ep.Distro, ep.AgentVersion), ip)
	s.Broadcast("endpoints_changed")

	writeJSON(w, http.StatusOK, model.EnrollResponse{
		EndpointID:          ep.ID,
		EndpointName:        ep.Name,
		DeviceToken:         deviceToken,
		ManifestPublicKey:   s.signer.PublicKeyBase64(),
		ManifestKeyID:       s.signer.KeyID,
		PollIntervalSeconds: s.store.GetPollIntervalSeconds(),
	})
}

func (s *Server) authenticateAgent(r *http.Request) (*model.Endpoint, error) {
	endpointID := strings.TrimSpace(r.Header.Get("X-Truster-Endpoint-ID"))
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(auth, "Bearer ") {
		return nil, store.ErrNotFound
	}
	deviceToken := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	return s.store.AuthenticateEndpoint(endpointID, deviceToken)
}

func (s *Server) handleAgentManifest(w http.ResponseWriter, r *http.Request) {
	ctx, span := s.tracer().Start(r.Context(), "truster.agent.manifest")
	defer span.End()

	ep, err := s.authenticateAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid endpoint credentials")
		return
	}

	allCerts, err := s.store.ListCertificates()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load certificates")
		return
	}
	desired := store.DesiredCertsForEndpoint(allCerts, ep.Tags)
	manifestCerts := make([]model.ManifestCert, 0, len(desired))
	for _, c := range desired {
		manifestCerts = append(manifestCerts, model.ManifestCert{
			ID:     c.ID,
			Name:   c.Name,
			SHA256: c.SHA256,
			SHA1:   c.SHA1,
			IsCA:   c.IsCA,
			PEM:    c.PEM,
		})
	}

	version, _ := s.store.GetManifestVersion()
	now := time.Now().UTC()
	payload := model.ManifestPayload{
		Version:             version,
		EndpointID:          ep.ID,
		IssuedAt:            now,
		ExpiresAt:           now.Add(15 * time.Minute),
		PollIntervalSeconds: s.store.GetPollIntervalSeconds(),
		Certificates:        manifestCerts,
	}

	signed, err := s.signer.SignManifest(payload)
	if err != nil {
		if s.telemetry != nil && s.telemetry.SignCount != nil {
			s.telemetry.SignCount.Add(ctx, 1, metric.WithAttributes(attribute.String("result", "failure")))
		}
		writeError(w, http.StatusInternalServerError, "failed to sign manifest")
		return
	}

	span.SetAttributes(
		attribute.String("truster.endpoint.id", ep.ID),
		attribute.Int64("truster.manifest.version", version),
		attribute.Int("truster.manifest.certs", len(manifestCerts)),
	)
	if s.telemetry != nil && s.telemetry.SignCount != nil {
		s.telemetry.SignCount.Add(ctx, 1, metric.WithAttributes(attribute.String("result", "success")))
	}

	writeJSON(w, http.StatusOK, signed)
}

func (s *Server) handleAgentReport(w http.ResponseWriter, r *http.Request) {
	ctx, span := s.tracer().Start(r.Context(), "truster.agent.report")
	defer span.End()

	ep, err := s.authenticateAgent(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid endpoint credentials")
		return
	}

	var req model.AgentReportRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid report payload")
		return
	}

	prevStatus := ep.Status
	updated, err := s.store.RecordAgentReport(ep.ID, req, clientIP(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to record endpoint report")
		return
	}

	span.SetAttributes(
		attribute.String("truster.endpoint.id", updated.ID),
		attribute.String("truster.endpoint.status", updated.Status),
		attribute.Int("truster.endpoint.installed_certs", updated.InstalledCount),
		attribute.Int("truster.endpoint.expected_certs", updated.ExpectedCount),
	)
	if s.telemetry != nil && s.telemetry.ReportCount != nil {
		s.telemetry.ReportCount.Add(ctx, 1, metric.WithAttributes(attribute.String("status", updated.Status)))
	}

	if prevStatus != updated.Status || req.LastError != "" {
		details := fmt.Sprintf("status=%s (%d/%d certs) manifest_v=%d",
			updated.Status, updated.InstalledCount, updated.ExpectedCount, updated.ManifestVersion)
		if req.LastError != "" {
			details += " error=" + req.LastError
		}
		s.store.LogAudit("agent:"+updated.Name, "agent.status", "endpoint", updated.ID, updated.Name, details, clientIP(r))
	}
	s.Broadcast("endpoints_changed")

	writeJSON(w, http.StatusOK, map[string]any{
		"status":                updated.Status,
		"poll_interval_seconds": s.store.GetPollIntervalSeconds(),
	})
}
