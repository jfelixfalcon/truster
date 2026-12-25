package agent

import (
	"context"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	"truster/internal/certutil"
	"truster/internal/crypto"
	"truster/internal/model"
	"truster/internal/telemetry"
)

// Reconciler fetches signed manifests, verifies integrity, reconciles the OS trust store,
// detects drift, and reports accurate endpoint status back to the server.
type Reconciler struct {
	cfg          *Config
	client       *Client
	store        TrustStore
	agentVersion string
}

func NewReconciler(cfg *Config, client *Client, trustStore TrustStore, agentVersion string) *Reconciler {
	return &Reconciler{
		cfg:          cfg,
		client:       client,
		store:        trustStore,
		agentVersion: agentVersion,
	}
}

// ReconcileOnce executes a full verify -> diff -> apply -> re-verify -> report cycle.
// Returns the effective poll interval in seconds.
func (r *Reconciler) ReconcileOnce(ctx context.Context) (int, error) {
	ctx, span := otel.Tracer(telemetry.InstrumentationScope).Start(ctx, "truster.agent.reconcile")
	defer span.End()
	span.SetAttributes(
		attribute.String("truster.endpoint.id", r.cfg.EndpointID),
		attribute.String("truster.truststore", r.store.Name()),
	)

	pollSec := r.cfg.PollIntervalSeconds
	if pollSec < 5 {
		pollSec = 30
	}

	signed, err := r.client.FetchManifest(ctx)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		return pollSec, fmt.Errorf("fetch manifest: %w", err)
	}

	payload, err := crypto.VerifyManifest(signed, r.cfg.ManifestPublicKey)
	if err != nil {
		r.reportFailure(ctx, 0, fmt.Sprintf("manifest signature verification failed: %v", err))
		return pollSec, fmt.Errorf("verify manifest signature: %w", err)
	}

	if payload.EndpointID != "" && payload.EndpointID != r.cfg.EndpointID {
		errMsg := fmt.Sprintf("manifest endpoint mismatch: got %s, expected %s", payload.EndpointID, r.cfg.EndpointID)
		r.reportFailure(ctx, payload.Version, errMsg)
		return pollSec, fmt.Errorf("%s", errMsg)
	}

	// Reject stale/replayed manifests beyond a 5-minute clock-skew grace window.
	if time.Now().UTC().After(payload.ExpiresAt.Add(5 * time.Minute)) {
		errMsg := fmt.Sprintf("manifest expired at %s", payload.ExpiresAt.Format(time.RFC3339))
		r.reportFailure(ctx, payload.Version, errMsg)
		return pollSec, fmt.Errorf("%s", errMsg)
	}

	if payload.PollIntervalSeconds >= 5 {
		pollSec = payload.PollIntervalSeconds
	}

	// Validate every certificate in the manifest before making any OS trust store changes.
	desiredMap := make(map[string]model.ManifestCert, len(payload.Certificates))
	for _, mc := range payload.Certificates {
		parsed, err := certutil.ParseCertificate([]byte(mc.PEM))
		if err != nil {
			errMsg := fmt.Sprintf("invalid certificate %q in manifest: %v", mc.Name, err)
			r.reportFailure(ctx, payload.Version, errMsg)
			return pollSec, fmt.Errorf("%s", errMsg)
		}
		if !strings.EqualFold(parsed.SHA256, mc.SHA256) {
			errMsg := fmt.Sprintf("certificate %q SHA-256 mismatch", mc.Name)
			r.reportFailure(ctx, payload.Version, errMsg)
			return pollSec, fmt.Errorf("%s", errMsg)
		}
		mc.SHA256 = parsed.SHA256
		mc.SHA1 = parsed.SHA1
		mc.PEM = parsed.PEM
		desiredMap[mc.SHA256] = mc
	}

	currentFPs, err := r.store.ListManaged()
	if err != nil {
		r.reportFailure(ctx, payload.Version, fmt.Sprintf("list trust store: %v", err))
		return pollSec, fmt.Errorf("list managed certs: %w", err)
	}
	currentSet := make(map[string]struct{}, len(currentFPs))
	for _, fp := range currentFPs {
		currentSet[strings.ToLower(fp)] = struct{}{}
	}

	changed := false
	certErrors := make(map[string]string)
	var errMessages []string

	// 1. Install missing desired certificates.
	for fp, mc := range desiredMap {
		if _, exists := currentSet[fp]; !exists {
			log.Printf("Installing certificate %q (%s) into %s", mc.Name, fp[:12], r.store.Name())
			if err := r.store.Install(mc); err != nil {
				certErrors[fp] = err.Error()
				errMessages = append(errMessages, fmt.Sprintf("install %s: %v", mc.Name, err))
			} else {
				changed = true
			}
		}
	}

	// 2. Remove managed certificates no longer in desired manifest.
	for fp := range currentSet {
		if _, wanted := desiredMap[fp]; !wanted {
			log.Printf("Removing revoked/unassigned certificate (%s) from %s", fp[:12], r.store.Name())
			if err := r.store.Remove(fp); err != nil {
				errMessages = append(errMessages, fmt.Sprintf("remove %s: %v", fp[:12], err))
			} else {
				changed = true
			}
		}
	}

	// 3. Ensure platform browser stores (e.g. Linux Chrome NSS / Firefox policy) are in sync even if OS anchor files existed.
	type browserSyncer interface {
		SyncBrowsers(desired []model.ManifestCert) (bool, error)
	}
	if bs, ok := r.store.(browserSyncer); ok {
		bChanged, bErr := bs.SyncBrowsers(payload.Certificates)
		if bErr != nil {
			errMessages = append(errMessages, fmt.Sprintf("browser trust sync: %v", bErr))
		}
		if bChanged {
			changed = true
		}
	}

	// 4. Rebuild OS certificate bundle if anything changed.
	if changed {
		if err := r.store.Refresh(); err != nil {
			errMessages = append(errMessages, fmt.Sprintf("refresh trust store: %v", err))
		}
	}

	// 4. Re-verify actual state on disk / in OS store after reconciliation.
	verifiedFPs, err := r.store.ListManaged()
	if err != nil {
		errMessages = append(errMessages, fmt.Sprintf("verify trust store: %v", err))
		verifiedFPs = currentFPs
	}
	slices.Sort(verifiedFPs)
	verifiedSet := make(map[string]struct{}, len(verifiedFPs))
	for _, fp := range verifiedFPs {
		verifiedSet[strings.ToLower(fp)] = struct{}{}
	}

	certStatuses := make([]model.CertSyncStatus, 0, len(payload.Certificates))
	allInstalled := true
	for _, mc := range payload.Certificates {
		fp := strings.ToLower(mc.SHA256)
		st := model.CertSyncStatus{
			SHA256: fp,
			Name:   mc.Name,
		}
		if e, hasErr := certErrors[fp]; hasErr {
			st.State = "error"
			st.Error = e
			allInstalled = false
		} else if _, ok := verifiedSet[fp]; ok {
			st.State = "installed"
		} else {
			st.State = "missing"
			allInstalled = false
		}
		certStatuses = append(certStatuses, st)
	}

	// Also ensure no stale managed cert remains.
	extraPresent := false
	for fp := range verifiedSet {
		if _, wanted := desiredMap[fp]; !wanted {
			extraPresent = true
			break
		}
	}

	lastErr := strings.Join(errMessages, "; ")
	synced := allInstalled && !extraPresent && lastErr == ""

	host := DetectHostInfo()
	report := model.AgentReportRequest{
		Hostname:              host.Hostname,
		OS:                    host.OS,
		Arch:                  host.Arch,
		Distro:                host.Distro,
		IPAddress:             host.IPAddress,
		AgentVersion:          r.agentVersion,
		ManifestVersion:       payload.Version,
		InstalledFingerprints: verifiedFPs,
		CertStatuses:          certStatuses,
		LastError:             lastErr,
		Synced:                synced,
	}

	if newPoll, err := r.client.SendReport(ctx, report); err != nil {
		return pollSec, fmt.Errorf("send report: %w", err)
	} else if newPoll >= 5 {
		pollSec = newPoll
	}

	if lastErr != "" {
		return pollSec, fmt.Errorf("reconcile completed with errors: %s", lastErr)
	}
	return pollSec, nil
}

func (r *Reconciler) reportFailure(ctx context.Context, manifestVersion int64, errMsg string) {
	installed, _ := r.store.ListManaged()
	host := DetectHostInfo()
	_, _ = r.client.SendReport(ctx, model.AgentReportRequest{
		Hostname:              host.Hostname,
		OS:                    host.OS,
		Arch:                  host.Arch,
		Distro:                host.Distro,
		IPAddress:             host.IPAddress,
		AgentVersion:          r.agentVersion,
		ManifestVersion:       manifestVersion,
		InstalledFingerprints: installed,
		CertStatuses:          []model.CertSyncStatus{},
		LastError:             errMsg,
		Synced:                false,
	})
}
