package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"truster/internal/agent"
	"truster/internal/certutil"
	"truster/internal/crypto"
	"truster/internal/model"
	"truster/internal/server"
	"truster/internal/store"
)

type memoryTrustStore struct {
	certs       map[string]model.ManifestCert
	refreshCnt  int
	installCnt  int
	removeCnt   int
}

func newMemoryTrustStore() *memoryTrustStore {
	return &memoryTrustStore{certs: make(map[string]model.ManifestCert)}
}

func (m *memoryTrustStore) Name() string { return "memory-mock-store" }
func (m *memoryTrustStore) ListManaged() ([]string, error) {
	out := make([]string, 0, len(m.certs))
	for fp := range m.certs {
		out = append(out, fp)
	}
	return out, nil
}
func (m *memoryTrustStore) Install(c model.ManifestCert) error {
	m.certs[strings.ToLower(c.SHA256)] = c
	m.installCnt++
	return nil
}
func (m *memoryTrustStore) Remove(fp string) error {
	delete(m.certs, strings.ToLower(fp))
	m.removeCnt++
	return nil
}
func (m *memoryTrustStore) Refresh() error {
	m.refreshCnt++
	return nil
}

func makeCA(t *testing.T, cn string) (certPEM string, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kDER, _ := x509.MarshalECPrivateKey(priv)
	kBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
	return string(cBytes), string(kBytes)
}

func TestEndToEnd_AdminCertAgentSyncDriftAndRevoke(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	defer st.Close()

	signer, err := crypto.LoadOrCreateSigner(filepath.Join(t.TempDir(), "signing.key"))
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}

	srv := server.New(st, signer, server.Config{
		Version:    "test",
		TLSEnabled: true,
	})
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()

	tlsPin := certutil.FingerprintSHA256(ts.Certificate().Raw)

	jar, _ := cookiejar.New(nil)
	adminHTTP := ts.Client()
	adminHTTP.Jar = jar

	doAdmin := func(method, path string, body any) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := adminHTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Initial setup succeeds once and blocks second attempt
	resp := doAdmin(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 setup, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	resp2 := doAdmin(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "attacker",
		"password": "StrongPassword123!",
	})
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on duplicate setup, got %d", resp2.StatusCode)
	}
	resp2.Body.Close()

	// 2. Uploading a private key must be rejected with 400
	caPEM, keyPEM := makeCA(t, "LAN Internal Root CA")
	badCertResp := doAdmin(http.MethodPost, "/api/v1/certificates", map[string]any{
		"name": "Leaked Bundle",
		"pem":  caPEM + "\n" + keyPEM,
	})
	if badCertResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting private key, got %d", badCertResp.StatusCode)
	}
	badCertResp.Body.Close()

	// 3. Upload valid public Root CA
	certResp := doAdmin(http.MethodPost, "/api/v1/certificates", map[string]any{
		"name":        "LAN Internal Root CA",
		"description": "Homelab CA",
		"pem":         caPEM,
		"enabled":     true,
		"target_tags": []string{},
	})
	if certResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating cert, got %d", certResp.StatusCode)
	}
	var createdCert model.Certificate
	_ = json.NewDecoder(certResp.Body).Decode(&createdCert)
	certResp.Body.Close()

	// 4. Pre-register endpoint & obtain single-use enrollment token
	epResp := doAdmin(http.MethodPost, "/api/v1/endpoints", map[string]any{
		"name":      "workstation-01",
		"tags":      []string{"linux"},
		"ttl_hours": 1,
	})
	if epResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating endpoint, got %d", epResp.StatusCode)
	}
	var epCreated struct {
		Endpoint model.Endpoint `json:"endpoint"`
		RawToken string         `json:"raw_token"`
	}
	_ = json.NewDecoder(epResp.Body).Decode(&epCreated)
	epResp.Body.Close()
	if epCreated.Endpoint.Status != model.StatusPendingEnrollment {
		t.Fatalf("expected pending_enrollment, got %s", epCreated.Endpoint.Status)
	}

	// 5. Agent enrolls using pinned TLS SHA-256 fingerprint
	ctx := context.Background()
	enrollClient := agent.NewClient(ts.URL, "", "", tlsPin)
	enrolled, err := enrollClient.Enroll(ctx, model.EnrollRequest{
		Token:        epCreated.RawToken,
		Hostname:     "workstation-01.lan",
		OS:           "linux",
		Arch:         "amd64",
		Distro:       "Ubuntu 24.04",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("agent enroll failed: %v", err)
	}
	if enrolled.EndpointID != epCreated.Endpoint.ID {
		t.Fatalf("expected pre-registered endpoint ID %s, got %s", epCreated.Endpoint.ID, enrolled.EndpointID)
	}

	// Reusing single-use token must fail
	if _, err := enrollClient.Enroll(ctx, model.EnrollRequest{Token: epCreated.RawToken}); err == nil {
		t.Fatalf("expected reused single-use enrollment token to fail")
	}

	// Wrong TLS pin must be rejected by agent client
	wrongPinClient := agent.NewClient(ts.URL, enrolled.EndpointID, enrolled.DeviceToken, strings.Repeat("0", 64))
	if _, err := wrongPinClient.FetchManifest(ctx); err == nil {
		t.Fatalf("expected TLS pin mismatch error")
	}

	// 6. Agent reconciles -> installs cert -> server reports status=synced (1/1)
	cfg := &agent.Config{
		ServerURL:           ts.URL,
		EndpointID:          enrolled.EndpointID,
		EndpointName:        enrolled.EndpointName,
		DeviceToken:         enrolled.DeviceToken,
		ManifestPublicKey:   enrolled.ManifestPublicKey,
		ManifestKeyID:       enrolled.ManifestKeyID,
		TLSPin:              tlsPin,
		PollIntervalSeconds: 30,
	}
	agentClient := agent.NewClient(cfg.ServerURL, cfg.EndpointID, cfg.DeviceToken, cfg.TLSPin)
	mockStore := newMemoryTrustStore()
	rec := agent.NewReconciler(cfg, agentClient, mockStore, "0.1.0")

	if _, err := rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("first ReconcileOnce failed: %v", err)
	}
	if mockStore.installCnt != 1 || mockStore.refreshCnt != 1 {
		t.Fatalf("expected 1 install and 1 refresh, got install=%d refresh=%d", mockStore.installCnt, mockStore.refreshCnt)
	}

	epAfterSync, err := st.GetEndpoint(enrolled.EndpointID)
	if err != nil {
		t.Fatal(err)
	}
	if epAfterSync.Status != model.StatusSynced || epAfterSync.InstalledCount != 1 || epAfterSync.ExpectedCount != 1 {
		t.Fatalf("expected synced 1/1, got status=%s %d/%d", epAfterSync.Status, epAfterSync.InstalledCount, epAfterSync.ExpectedCount)
	}

	// 7. Simulate drift: someone manually deletes the cert on the endpoint -> reconciler heals it!
	delete(mockStore.certs, createdCert.SHA256)
	if _, err := rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("drift-healing ReconcileOnce failed: %v", err)
	}
	if mockStore.installCnt != 2 || len(mockStore.certs) != 1 {
		t.Fatalf("expected drift to be automatically healed (installCnt=%d, len=%d)", mockStore.installCnt, len(mockStore.certs))
	}

	// 8. Admin deletes certificate -> agent cleanly uninstalls it on next sync
	delResp := doAdmin(http.MethodDelete, "/api/v1/certificates/"+createdCert.ID, nil)
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 deleting cert, got %d", delResp.StatusCode)
	}
	delResp.Body.Close()

	// Before agent syncs, server immediately flags endpoint as drifted
	epBeforeRevokeSync, _ := st.GetEndpoint(enrolled.EndpointID)
	if epBeforeRevokeSync.Status != model.StatusDrifted {
		t.Fatalf("expected drifted immediately after cert deletion, got %s", epBeforeRevokeSync.Status)
	}

	if _, err := rec.ReconcileOnce(ctx); err != nil {
		t.Fatalf("revoke ReconcileOnce failed: %v", err)
	}
	if mockStore.removeCnt != 1 || len(mockStore.certs) != 0 {
		t.Fatalf("expected cert removed from trust store (removeCnt=%d, len=%d)", mockStore.removeCnt, len(mockStore.certs))
	}

	epAfterRevoke, _ := st.GetEndpoint(enrolled.EndpointID)
	if epAfterRevoke.Status != model.StatusSynced || epAfterRevoke.InstalledCount != 0 || epAfterRevoke.ExpectedCount != 0 {
		t.Fatalf("expected synced 0/0 after revoke, got status=%s %d/%d", epAfterRevoke.Status, epAfterRevoke.InstalledCount, epAfterRevoke.ExpectedCount)
	}

	// 9. Verify audit trail recorded security events
	logs, err := st.ListAuditLogs(50)
	if err != nil || len(logs) < 4 {
		t.Fatalf("expected audit events recorded, got %d (err=%v)", len(logs), err)
	}

	// 10. Verify OIDC config API: fail-closed allowlist, encrypted secret, never leaked on GET
	badOIDC := doAdmin(http.MethodPut, "/api/v1/oidc/config", map[string]any{
		"enabled":       true,
		"provider_name": "Google",
		"issuer_url":    "https://accounts.google.com",
		"client_id":     "cid-123.apps.googleusercontent.com",
		"client_secret": "GOCSPX-super-secret",
	})
	if badOIDC.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when enabling OIDC without allowlist, got %d", badOIDC.StatusCode)
	}
	badOIDC.Body.Close()

	goodOIDC := doAdmin(http.MethodPut, "/api/v1/oidc/config", map[string]any{
		"enabled":        true,
		"provider_name":  "Google",
		"issuer_url":     "https://accounts.google.com",
		"client_id":      "cid-123.apps.googleusercontent.com",
		"client_secret":  "GOCSPX-super-secret",
		"allowed_emails": []string{"owner@example.com"},
	})
	if goodOIDC.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 saving valid OIDC config, got %d", goodOIDC.StatusCode)
	}
	var oidcView model.OIDCConfigView
	_ = json.NewDecoder(goodOIDC.Body).Decode(&oidcView)
	goodOIDC.Body.Close()
	if !oidcView.Enabled || !oidcView.HasClientSecret || oidcView.ProviderName != "Google" {
		t.Fatalf("unexpected OIDC view: %+v", oidcView)
	}

	// Verify /api/v1/auth/status advertises Google OIDC and returns user profile
	authStatusResp := doAdmin(http.MethodGet, "/api/v1/auth/status", nil)
	var authStatus struct {
		OIDCEnabled      bool               `json:"oidc_enabled"`
		OIDCProviderName string             `json:"oidc_provider_name"`
		User             *model.UserProfile `json:"user"`
	}
	_ = json.NewDecoder(authStatusResp.Body).Decode(&authStatus)
	authStatusResp.Body.Close()
	if !authStatus.OIDCEnabled || authStatus.OIDCProviderName != "Google" {
		t.Fatalf("expected auth status to advertise Google OIDC, got %+v", authStatus)
	}
	if authStatus.User == nil || authStatus.User.Role != "Administrator" || authStatus.User.DisplayName != "admin" {
		t.Fatalf("expected enriched local user profile, got %+v", authStatus.User)
	}

	// Verify OIDC profile upsert stores name, email, avatar picture, Google Workspace hd, and refreshes on re-login
	oidcProf, err := st.UpsertOIDCUser(
		"jane.doe@corp.example.com",
		"Jane Doe",
		"https://lh3.googleusercontent.com/a/example",
		"Google",
		"corp.example.com",
		"sub-999",
	)
	if err != nil {
		t.Fatalf("UpsertOIDCUser: %v", err)
	}
	if oidcProf.DisplayName != "Jane Doe" || oidcProf.Email != "jane.doe@corp.example.com" ||
		oidcProf.PictureURL != "https://lh3.googleusercontent.com/a/example" ||
		oidcProf.HostedDomain != "corp.example.com" || oidcProf.AuthProvider != "Google" {
		t.Fatalf("unexpected OIDC user profile: %+v", oidcProf)
	}
}

func TestAndroidEnrollmentCommandsAndAPKDownload(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	defer st.Close()

	signer, err := crypto.LoadOrCreateSigner(filepath.Join(t.TempDir(), "signing.key"))
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}

	agentsDir := t.TempDir()
	fakeAPK := []byte("PK\x03\x04truster-android-test-apk")
	if err := os.WriteFile(filepath.Join(agentsDir, "truster-android.apk"), fakeAPK, 0o644); err != nil {
		t.Fatal(err)
	}

	fakePin := strings.Repeat("a", 64)
	srv := server.New(st, signer, server.Config{
		Version:        "test",
		TLSEnabled:     true,
		TLSFingerprint: fakePin,
		AgentsDir:      agentsDir,
	})
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	adminHTTP := ts.Client()
	adminHTTP.Jar = jar

	doJSON := func(method, path string, body any) *http.Response {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, &buf)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := adminHTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	resp := doJSON(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"username": "admin",
		"password": "StrongPassword123!",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup status: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Verify /downloads/truster-android.apk serves with Android APK content-type and SHA-256 header.
	apkResp, err := adminHTTP.Get(ts.URL + "/downloads/truster-android.apk")
	if err != nil {
		t.Fatal(err)
	}
	defer apkResp.Body.Close()
	if apkResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 downloading APK, got %d", apkResp.StatusCode)
	}
	if ct := apkResp.Header.Get("Content-Type"); ct != "application/vnd.android.package-archive" {
		t.Fatalf("expected Android APK content-type, got %q", ct)
	}
	if apkResp.Header.Get("X-Truster-SHA256") == "" {
		t.Fatalf("expected X-Truster-SHA256 header on APK download")
	}

	// Verify pre-registering an Android endpoint returns truster://enroll URI and APK URL.
	epResp := doJSON(http.MethodPost, "/api/v1/endpoints", map[string]any{
		"name":      "pixel-9-pro",
		"tags":      []string{"mobile", "android"},
		"ttl_hours": 1,
	})
	if epResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 creating endpoint, got %d", epResp.StatusCode)
	}
	var created struct {
		Endpoint model.Endpoint    `json:"endpoint"`
		RawToken string            `json:"raw_token"`
		Commands map[string]string `json:"commands"`
	}
	_ = json.NewDecoder(epResp.Body).Decode(&created)
	epResp.Body.Close()

	androidURI := created.Commands["android"]
	parsed, err := url.Parse(androidURI)
	if err != nil {
		t.Fatalf("parse android URI %q: %v", androidURI, err)
	}
	if parsed.Scheme != "truster" || parsed.Host != "enroll" {
		t.Fatalf("unexpected android URI scheme/host: %s", androidURI)
	}
	q := parsed.Query()
	if q.Get("token") != created.RawToken || q.Get("pin") != fakePin || q.Get("name") != "pixel-9-pro" {
		t.Fatalf("unexpected android URI query params: %v", q)
	}
	if !strings.HasSuffix(created.Commands["android_apk_url"], "/downloads/truster-android.apk") {
		t.Fatalf("unexpected android_apk_url: %s", created.Commands["android_apk_url"])
	}

	// Verify enrolling an Android device works end-to-end and reports online/synced status.
	tlsPin := certutil.FingerprintSHA256(ts.Certificate().Raw)
	client := agent.NewClient(ts.URL, "", "", tlsPin)
	enrolled, err := client.Enroll(context.Background(), model.EnrollRequest{
		Token:        created.RawToken,
		Hostname:     "pixel-9-pro",
		OS:           "android",
		Arch:         "arm64",
		Distro:       "Android 15 (Guided)",
		AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("android enroll failed: %v", err)
	}
	ep, err := st.GetEndpoint(enrolled.EndpointID)
	if err != nil {
		t.Fatal(err)
	}
	if ep.OS != "android" || !ep.Online {
		t.Fatalf("expected enrolled Android endpoint to be online, got os=%s online=%v", ep.OS, ep.Online)
	}
}
