package model

import (
	"encoding/json"
	"time"
)

// Certificate represents a trusted X.509 certificate managed by Truster.
type Certificate struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	PEM         string    `json:"pem"`
	SHA256      string    `json:"sha256"`
	SHA1        string    `json:"sha1"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Serial      string    `json:"serial"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	IsCA        bool      `json:"is_ca"`
	DNSNames    []string  `json:"dns_names"`
	IPAddresses []string  `json:"ip_addresses"`
	KeyAlgo     string    `json:"key_algo"`
	Enabled     bool      `json:"enabled"`
	TargetTags  []string  `json:"target_tags"` // empty means all endpoints
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`

	// Computed fields returned in API responses
	Expired      bool `json:"expired"`
	ExpiringSoon bool `json:"expiring_soon"` // within 30 days
}

// CertSyncStatus captures the installation state of one certificate on an endpoint.
type CertSyncStatus struct {
	SHA256 string `json:"sha256"`
	Name   string `json:"name"`
	State  string `json:"state"` // installed | missing | error
	Error  string `json:"error,omitempty"`
}

// EndpointStatus values computed server-side.
const (
	StatusPendingEnrollment = "pending_enrollment"
	StatusSynced            = "synced"
	StatusDrifted           = "drifted"
	StatusError             = "error"
	StatusOffline           = "offline"
)

// Endpoint represents a computer enrolled with (or pre-registered for) Truster.
type Endpoint struct {
	ID                    string           `json:"id"`
	Name                  string           `json:"name"`
	Hostname              string           `json:"hostname"`
	OS                    string           `json:"os"`     // linux, darwin, windows, android
	Arch                  string           `json:"arch"`   // amd64, arm64, arm
	Distro                string           `json:"distro"` // ubuntu, debian, fedora, arch, macos, windows, android
	IPAddress             string           `json:"ip_address"`
	AgentVersion          string           `json:"agent_version"`
	Tags                  []string         `json:"tags"`
	ManifestVersion       int64            `json:"manifest_version"`
	InstalledFingerprints []string         `json:"installed_fingerprints"`
	CertStatuses          []CertSyncStatus `json:"cert_statuses"`
	LastError             string           `json:"last_error"`
	LastSeenAt            *time.Time       `json:"last_seen_at"`
	LastSyncAt            *time.Time       `json:"last_sync_at"`
	EnrolledAt            *time.Time       `json:"enrolled_at"`
	CreatedAt             time.Time        `json:"created_at"`
	UpdatedAt             time.Time        `json:"updated_at"`

	// Computed real-time fields
	Status         string `json:"status"`
	Online         bool   `json:"online"`
	ExpectedCount  int    `json:"expected_count"`
	InstalledCount int    `json:"installed_count"`
}

// EnrollmentToken authorizes one or more agents to enroll.
type EnrollmentToken struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	EndpointID string     `json:"endpoint_id,omitempty"` // optional pre-registered endpoint binding
	Tags       []string   `json:"tags"`
	ExpiresAt  time.Time  `json:"expires_at"`
	MaxUses    int        `json:"max_uses"` // 0 = unlimited until expiry
	Uses       int        `json:"uses"`
	Revoked    bool       `json:"revoked"`
	CreatedAt  time.Time  `json:"created_at"`
	CreatedBy  string     `json:"created_by"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// AuditEvent records a security-relevant administrative or agent action.
type AuditEvent struct {
	ID         int64     `json:"id"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	TargetName string    `json:"target_name"`
	Details    string    `json:"details"`
	IPAddress  string    `json:"ip_address"`
	CreatedAt  time.Time `json:"created_at"`
}

// ManifestCert is a single desired certificate inside a signed manifest.
type ManifestCert struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	SHA1   string `json:"sha1"`
	IsCA   bool   `json:"is_ca"`
	PEM    string `json:"pem"`
}

// ManifestPayload is the canonical signed desired-state document for an endpoint.
type ManifestPayload struct {
	Version             int64          `json:"version"`
	EndpointID          string         `json:"endpoint_id"`
	IssuedAt            time.Time      `json:"issued_at"`
	ExpiresAt           time.Time      `json:"expires_at"`
	PollIntervalSeconds int            `json:"poll_interval_seconds"`
	Certificates        []ManifestCert `json:"certificates"`
}

// SignedManifest wraps raw canonical Payload bytes with an Ed25519 signature.
type SignedManifest struct {
	Payload   json.RawMessage `json:"payload"`
	Signature string          `json:"signature"` // standard base64 Ed25519 signature over Payload bytes
	KeyID     string          `json:"key_id"`
}

// EnrollRequest is sent by truster-agent during initial registration.
type EnrollRequest struct {
	Token        string `json:"token"`
	Name         string `json:"name,omitempty"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	Distro       string `json:"distro"`
	IPAddress    string `json:"ip_address"`
	AgentVersion string `json:"agent_version"`
}

// EnrollResponse returns the endpoint identity, bearer token, and pinned signing key.
type EnrollResponse struct {
	EndpointID          string `json:"endpoint_id"`
	EndpointName        string `json:"endpoint_name"`
	DeviceToken         string `json:"device_token"`
	ManifestPublicKey   string `json:"manifest_public_key"` // base64 Ed25519 public key
	ManifestKeyID       string `json:"manifest_key_id"`
	PollIntervalSeconds int    `json:"poll_interval_seconds"`
}

// AgentReportRequest is sent by truster-agent on each poll/reconcile cycle.
type AgentReportRequest struct {
	Hostname              string           `json:"hostname"`
	OS                    string           `json:"os"`
	Arch                  string           `json:"arch"`
	Distro                string           `json:"distro"`
	IPAddress             string           `json:"ip_address"`
	AgentVersion          string           `json:"agent_version"`
	ManifestVersion       int64            `json:"manifest_version"`
	InstalledFingerprints []string         `json:"installed_fingerprints"`
	CertStatuses          []CertSyncStatus `json:"cert_statuses"`
	LastError             string           `json:"last_error"`
	Synced                bool             `json:"synced"`
}

// DashboardSummary powers the top-level overview page.
type DashboardSummary struct {
	TotalEndpoints       int   `json:"total_endpoints"`
	SyncedEndpoints      int   `json:"synced_endpoints"`
	DriftedEndpoints     int   `json:"drifted_endpoints"`
	ErrorEndpoints       int   `json:"error_endpoints"`
	OfflineEndpoints     int   `json:"offline_endpoints"`
	PendingEndpoints     int   `json:"pending_endpoints"`
	TotalCertificates    int   `json:"total_certificates"`
	ActiveCertificates   int   `json:"active_certificates"`
	ExpiringSoonCerts    int   `json:"expiring_soon_certs"`
	ExpiredCertificates  int   `json:"expired_certificates"`
	ManifestVersion      int64 `json:"manifest_version"`
	PollIntervalSeconds  int   `json:"poll_interval_seconds"`
}

// ServerInfo exposes non-secret server security metadata to authenticated admins.
type ServerInfo struct {
	Version             string   `json:"version"`
	ServerURL           string   `json:"server_url"`
	TLSEnabled          bool     `json:"tls_enabled"`
	TLSFingerprint      string   `json:"tls_fingerprint"`
	ManifestPublicKey   string   `json:"manifest_public_key"`
	ManifestKeyID       string   `json:"manifest_key_id"`
	PollIntervalSeconds int      `json:"poll_interval_seconds"`
	AvailableAgents     []string `json:"available_agents"`
	OTelEnabled         bool     `json:"otel_enabled"`
	OTelServiceName     string   `json:"otel_service_name"`
	OTelEndpoint        string   `json:"otel_endpoint"`
	OTelProtocol        string   `json:"otel_protocol"`
}

// UserProfile represents the authenticated administrator's enterprise profile metadata.
type UserProfile struct {
	ID           string     `json:"id"`
	Username     string     `json:"username"`
	DisplayName  string     `json:"display_name"`
	Email        string     `json:"email"`
	PictureURL   string     `json:"picture_url"`
	AuthProvider string     `json:"auth_provider"` // "local" or OIDC provider name (e.g. "Google")
	HostedDomain string     `json:"hosted_domain"` // Google Workspace domain (hd claim)
	Role         string     `json:"role"`
	LastLoginAt  *time.Time `json:"last_login_at,omitempty"`
}

// OIDCConfig holds OpenID Connect provider settings (persisted with encrypted client secret).
type OIDCConfig struct {
	Enabled           bool     `json:"enabled"`
	ProviderName      string   `json:"provider_name"`
	IssuerURL         string   `json:"issuer_url"`
	ClientID          string   `json:"client_id"`
	ClientSecret      string   `json:"client_secret,omitempty"` // plaintext in memory only; never returned by GET API
	RedirectURL       string   `json:"redirect_url"`
	Scopes            []string `json:"scopes"`
	AllowedEmails     []string `json:"allowed_emails"`
	AllowedDomains    []string `json:"allowed_domains"`
	DisableLocalLogin bool     `json:"disable_local_login"`
}

// OIDCConfigView is the safe admin API representation (never exposes ClientSecret).
type OIDCConfigView struct {
	Enabled             bool     `json:"enabled"`
	ProviderName        string   `json:"provider_name"`
	IssuerURL           string   `json:"issuer_url"`
	ClientID            string   `json:"client_id"`
	HasClientSecret     bool     `json:"has_client_secret"`
	RedirectURL         string   `json:"redirect_url"`
	ComputedRedirectURL string   `json:"computed_redirect_url"`
	Scopes              []string `json:"scopes"`
	AllowedEmails       []string `json:"allowed_emails"`
	AllowedDomains      []string `json:"allowed_domains"`
	DisableLocalLogin   bool     `json:"disable_local_login"`
}
