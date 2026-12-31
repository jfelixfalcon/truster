package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"truster/internal/crypto"
	"truster/internal/model"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

// Store wraps SQLite persistence for Truster.
type Store struct {
	db *sql.DB
}

// Open opens or initializes the SQLite database at dbPath.
func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			return nil, fmt.Errorf("mkdir db dir: %w", err)
		}
	}

	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// Single open connection avoids SQLITE_BUSY under concurrent heartbeats on Raspberry Pi.
	db.SetMaxOpenConns(1)

	if dbPath == ":memory:" {
		if _, err := db.Exec(`PRAGMA foreign_keys = ON;`); err != nil {
			db.Close()
			return nil, err
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate db: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		username TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		created_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS sessions (
		token_hash TEXT PRIMARY KEY,
		user_id TEXT NOT NULL,
		username TEXT NOT NULL,
		expires_at TEXT NOT NULL,
		created_at TEXT NOT NULL,
		FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
	);

	CREATE TABLE IF NOT EXISTS certificates (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		description TEXT NOT NULL DEFAULT '',
		pem TEXT NOT NULL,
		sha256 TEXT NOT NULL UNIQUE,
		sha1 TEXT NOT NULL,
		subject TEXT NOT NULL,
		issuer TEXT NOT NULL,
		serial TEXT NOT NULL,
		not_before TEXT NOT NULL,
		not_after TEXT NOT NULL,
		is_ca INTEGER NOT NULL DEFAULT 0,
		dns_names_json TEXT NOT NULL DEFAULT '[]',
		ip_addresses_json TEXT NOT NULL DEFAULT '[]',
		key_algo TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 1,
		target_tags_json TEXT NOT NULL DEFAULT '[]',
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS endpoints (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		hostname TEXT NOT NULL DEFAULT '',
		os TEXT NOT NULL DEFAULT '',
		arch TEXT NOT NULL DEFAULT '',
		distro TEXT NOT NULL DEFAULT '',
		ip_address TEXT NOT NULL DEFAULT '',
		agent_version TEXT NOT NULL DEFAULT '',
		tags_json TEXT NOT NULL DEFAULT '[]',
		device_token_hash TEXT NOT NULL DEFAULT '',
		manifest_version INTEGER NOT NULL DEFAULT 0,
		installed_fps_json TEXT NOT NULL DEFAULT '[]',
		cert_statuses_json TEXT NOT NULL DEFAULT '[]',
		last_error TEXT NOT NULL DEFAULT '',
		last_seen_at TEXT,
		last_sync_at TEXT,
		enrolled_at TEXT,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL
	);

	CREATE INDEX IF NOT EXISTS idx_endpoints_token ON endpoints(device_token_hash);

	CREATE TABLE IF NOT EXISTS enrollment_tokens (
		id TEXT PRIMARY KEY,
		label TEXT NOT NULL,
		token_hash TEXT NOT NULL UNIQUE,
		endpoint_id TEXT NOT NULL DEFAULT '',
		tags_json TEXT NOT NULL DEFAULT '[]',
		expires_at TEXT NOT NULL,
		max_uses INTEGER NOT NULL DEFAULT 1,
		uses INTEGER NOT NULL DEFAULT 0,
		revoked INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL,
		created_by TEXT NOT NULL DEFAULT '',
		last_used_at TEXT
	);

	CREATE TABLE IF NOT EXISTS audit_logs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		actor TEXT NOT NULL,
		action TEXT NOT NULL,
		target_type TEXT NOT NULL,
		target_id TEXT NOT NULL,
		target_name TEXT NOT NULL,
		details TEXT NOT NULL DEFAULT '',
		ip_address TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL
	);

	CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}

	defaults := map[string]string{
		"manifest_version":      "1",
		"poll_interval_seconds": "30",
	}
	for k, v := range defaults {
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO settings(key, value) VALUES(?, ?)`, k, v); err != nil {
			return err
		}
	}

	// Idempotent column migrations for rich enterprise user profiles (safe on existing SQLite DBs).
	userCols := []string{
		`ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN picture_url TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'local'`,
		`ALTER TABLE users ADD COLUMN hosted_domain TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN oidc_subject TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN last_login_at TEXT`,
	}
	for _, stmt := range userCols {
		if _, err := s.db.Exec(stmt); err != nil && !strings.Contains(strings.ToLower(err.Error()), "duplicate column") {
			return err
		}
	}
	return nil
}

// --- Settings ---

func (s *Store) GetSetting(key string) (string, error) {
	var val string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return val, err
}

func (s *Store) SetSetting(key, val string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, val)
	return err
}

func (s *Store) GetManifestVersion() (int64, error) {
	val, err := s.GetSetting("manifest_version")
	if err != nil {
		return 1, err
	}
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return 1, nil
	}
	return n, nil
}

func (s *Store) BumpManifestVersion() (int64, error) {
	v, err := s.GetManifestVersion()
	if err != nil {
		v = 1
	}
	v++
	if err := s.SetSetting("manifest_version", strconv.FormatInt(v, 10)); err != nil {
		return 0, err
	}
	return v, nil
}

func (s *Store) GetPollIntervalSeconds() int {
	val, err := s.GetSetting("poll_interval_seconds")
	if err != nil {
		return 30
	}
	n, err := strconv.Atoi(val)
	if err != nil || n < 5 {
		return 30
	}
	return n
}

// --- BIND9 DNS Configuration ---

func (s *Store) LoadDNSConfig(defaults model.DNSConfig) (model.DNSConfig, error) {
	raw, err := s.GetSetting("dns_config")
	if errors.Is(err, ErrNotFound) || strings.TrimSpace(raw) == "" {
		return defaults, nil
	}
	if err != nil {
		return defaults, err
	}
	cfg := defaults
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return defaults, err
	}
	return cfg, nil
}

func (s *Store) SaveDNSConfig(cfg model.DNSConfig) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.SetSetting("dns_config", string(b))
}

// --- Users & Sessions ---

func (s *Store) HasUsers() (bool, error) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) CreateUser(username, password string) (string, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return "", errors.New("username is required")
	}
	hash, err := crypto.HashPassword(password)
	if err != nil {
		return "", err
	}
	id, err := crypto.RandomHex(12)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`INSERT INTO users(id, username, password_hash, created_at) VALUES(?, ?, ?, ?)`, id, username, hash, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return "", ErrConflict
		}
		return "", err
	}
	return id, nil
}

func (s *Store) AuthenticateUser(username, password string) (string, string, error) {
	var id, uname, hash string
	err := s.db.QueryRow(`SELECT id, username, password_hash FROM users WHERE username = ?`, strings.TrimSpace(username)).Scan(&id, &uname, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", errors.New("invalid credentials")
	}
	if err != nil {
		return "", "", err
	}
	if !crypto.VerifyPassword(password, hash) {
		return "", "", errors.New("invalid credentials")
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.db.Exec(`UPDATE users SET last_login_at = ? WHERE id = ?`, now, id)
	return id, uname, nil
}

// UpsertOIDCUser creates or refreshes an OIDC user record with the latest enterprise
// profile attributes (display name, email, avatar picture, Google Workspace domain, subject).
func (s *Store) UpsertOIDCUser(email, displayName, pictureURL, providerName, hostedDomain, subject string) (*model.UserProfile, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil, errors.New("email is required")
	}
	displayName = strings.TrimSpace(displayName)
	if displayName == "" {
		displayName = email
	}
	providerName = strings.TrimSpace(providerName)
	if providerName == "" {
		providerName = "OIDC"
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)

	var id string
	err := s.db.QueryRow(`SELECT id FROM users WHERE username = ?`, email).Scan(&id)
	if err == nil {
		_, err = s.db.Exec(`
			UPDATE users SET
				display_name = ?,
				email = ?,
				picture_url = ?,
				auth_provider = ?,
				hosted_domain = ?,
				oidc_subject = ?,
				last_login_at = ?
			WHERE id = ?`,
			displayName, email, pictureURL, providerName, hostedDomain, subject, nowStr, id,
		)
		if err != nil {
			return nil, err
		}
		return s.GetUserProfile(id)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	id, err = crypto.RandomHex(12)
	if err != nil {
		return nil, err
	}
	// "!oidc" can never satisfy Argon2id VerifyPassword, ensuring OIDC users cannot log in with a password.
	_, err = s.db.Exec(`
		INSERT INTO users(
			id, username, password_hash, display_name, email, picture_url,
			auth_provider, hosted_domain, oidc_subject, last_login_at, created_at
		) VALUES(?, ?, '!oidc', ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, email, displayName, email, pictureURL, providerName, hostedDomain, subject, nowStr, nowStr,
	)
	if err != nil {
		return nil, err
	}
	return s.GetUserProfile(id)
}

// GetUserProfile returns the enriched UserProfile for an authenticated user ID.
func (s *Store) GetUserProfile(userID string) (*model.UserProfile, error) {
	var p model.UserProfile
	var lastLogin sql.NullString
	err := s.db.QueryRow(`
		SELECT id, username, display_name, email, picture_url, auth_provider, hosted_domain, last_login_at
		FROM users WHERE id = ?`, userID,
	).Scan(&p.ID, &p.Username, &p.DisplayName, &p.Email, &p.PictureURL, &p.AuthProvider, &p.HostedDomain, &lastLogin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if p.DisplayName == "" {
		p.DisplayName = p.Username
	}
	if p.AuthProvider == "" {
		p.AuthProvider = "local"
	}
	p.Role = "Administrator"
	if lastLogin.Valid && lastLogin.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastLogin.String); err == nil {
			p.LastLoginAt = &t
		}
	}
	return &p, nil
}

// LoadOIDCConfig loads and decrypts the persisted OIDC configuration from settings.
func (s *Store) LoadOIDCConfig(box *crypto.SecretBox) (model.OIDCConfig, error) {
	var cfg model.OIDCConfig
	raw, err := s.GetSetting("oidc_config_json")
	if errors.Is(err, ErrNotFound) || raw == "" {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, err
	}
	encSecret, err := s.GetSetting("oidc_client_secret_enc")
	if err == nil && encSecret != "" && box != nil {
		plain, derr := box.Decrypt(encSecret)
		if derr != nil {
			return cfg, fmt.Errorf("decrypt OIDC client secret: %w", derr)
		}
		cfg.ClientSecret = plain
	}
	return cfg, nil
}

// SaveOIDCConfig persists OIDC settings with the client secret encrypted via AES-256-GCM.
func (s *Store) SaveOIDCConfig(cfg model.OIDCConfig, box *crypto.SecretBox) error {
	secret := cfg.ClientSecret
	cfgNoSecret := cfg
	cfgNoSecret.ClientSecret = ""
	raw, err := json.Marshal(cfgNoSecret)
	if err != nil {
		return err
	}
	if err := s.SetSetting("oidc_config_json", string(raw)); err != nil {
		return err
	}
	if secret != "" && box != nil {
		enc, err := box.Encrypt(secret)
		if err != nil {
			return err
		}
		if err := s.SetSetting("oidc_client_secret_enc", enc); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) UpdateUserPassword(userID, newPassword string) error {
	hash, err := crypto.HashPassword(newPassword)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) CreateSession(userID, username string, ttl time.Duration) (string, time.Time, error) {
	tok, err := crypto.RandomToken("trst_sess_")
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err = s.db.Exec(`INSERT INTO sessions(token_hash, user_id, username, expires_at, created_at) VALUES(?, ?, ?, ?, ?)`,
		crypto.HashToken(tok), userID, username, exp.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return "", time.Time{}, err
	}
	// opportunistically prune expired sessions
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE expires_at < ?`, now.Format(time.RFC3339Nano))
	return tok, exp, nil
}

func (s *Store) ValidateSession(token string) (string, string, error) {
	if token == "" {
		return "", "", ErrNotFound
	}
	var userID, username, expStr string
	err := s.db.QueryRow(`SELECT user_id, username, expires_at FROM sessions WHERE token_hash = ?`, crypto.HashToken(token)).Scan(&userID, &username, &expStr)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	exp, err := time.Parse(time.RFC3339Nano, expStr)
	if err != nil || time.Now().UTC().After(exp) {
		_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, crypto.HashToken(token))
		return "", "", ErrNotFound
	}
	return userID, username, nil
}

func (s *Store) DeleteSession(token string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE token_hash = ?`, crypto.HashToken(token))
	return err
}

// --- Certificates ---

func (s *Store) CreateCertificate(cert *model.Certificate) error {
	if cert.ID == "" {
		id, err := crypto.RandomHex(12)
		if err != nil {
			return err
		}
		cert.ID = id
	}
	now := time.Now().UTC()
	cert.CreatedAt = now
	cert.UpdatedAt = now
	cert.TargetTags = normalizeTags(cert.TargetTags)

	dnsJSON, _ := json.Marshal(nonNilSlice(cert.DNSNames))
	ipJSON, _ := json.Marshal(nonNilSlice(cert.IPAddresses))
	tagsJSON, _ := json.Marshal(nonNilSlice(cert.TargetTags))

	_, err := s.db.Exec(`
		INSERT INTO certificates(
			id, name, description, pem, sha256, sha1, subject, issuer, serial,
			not_before, not_after, is_ca, dns_names_json, ip_addresses_json,
			key_algo, enabled, target_tags_json, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		cert.ID, cert.Name, cert.Description, cert.PEM, cert.SHA256, cert.SHA1,
		cert.Subject, cert.Issuer, cert.Serial,
		cert.NotBefore.UTC().Format(time.RFC3339Nano),
		cert.NotAfter.UTC().Format(time.RFC3339Nano),
		boolToInt(cert.IsCA), string(dnsJSON), string(ipJSON),
		cert.KeyAlgo, boolToInt(cert.Enabled), string(tagsJSON),
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return ErrConflict
		}
		return err
	}
	_, _ = s.BumpManifestVersion()
	enrichCert(cert)
	return nil
}

func (s *Store) ListCertificates() ([]model.Certificate, error) {
	rows, err := s.db.Query(`
		SELECT id, name, description, pem, sha256, sha1, subject, issuer, serial,
		       not_before, not_after, is_ca, dns_names_json, ip_addresses_json,
		       key_algo, enabled, target_tags_json, created_at, updated_at
		FROM certificates ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	certs := make([]model.Certificate, 0)
	for rows.Next() {
		c, err := scanCertificate(rows)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	return certs, rows.Err()
}

func (s *Store) GetCertificate(id string) (*model.Certificate, error) {
	row := s.db.QueryRow(`
		SELECT id, name, description, pem, sha256, sha1, subject, issuer, serial,
		       not_before, not_after, is_ca, dns_names_json, ip_addresses_json,
		       key_algo, enabled, target_tags_json, created_at, updated_at
		FROM certificates WHERE id = ?`, id)
	c, err := scanCertificate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (s *Store) UpdateCertificate(id string, name, description *string, enabled *bool, targetTags *[]string) (*model.Certificate, error) {
	existing, err := s.GetCertificate(id)
	if err != nil {
		return nil, err
	}
	if name != nil && strings.TrimSpace(*name) != "" {
		existing.Name = strings.TrimSpace(*name)
	}
	if description != nil {
		existing.Description = strings.TrimSpace(*description)
	}
	if enabled != nil {
		existing.Enabled = *enabled
	}
	if targetTags != nil {
		existing.TargetTags = normalizeTags(*targetTags)
	}
	existing.UpdatedAt = time.Now().UTC()
	tagsJSON, _ := json.Marshal(nonNilSlice(existing.TargetTags))

	_, err = s.db.Exec(`
		UPDATE certificates SET name = ?, description = ?, enabled = ?, target_tags_json = ?, updated_at = ?
		WHERE id = ?`,
		existing.Name, existing.Description, boolToInt(existing.Enabled), string(tagsJSON),
		existing.UpdatedAt.Format(time.RFC3339Nano), id,
	)
	if err != nil {
		return nil, err
	}
	_, _ = s.BumpManifestVersion()
	enrichCert(existing)
	return existing, nil
}

func (s *Store) DeleteCertificate(id string) (*model.Certificate, error) {
	existing, err := s.GetCertificate(id)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`DELETE FROM certificates WHERE id = ?`, id); err != nil {
		return nil, err
	}
	_, _ = s.BumpManifestVersion()
	return existing, nil
}

// DesiredCertsForEndpoint filters enabled certificates applicable to the given endpoint tags.
func DesiredCertsForEndpoint(allCerts []model.Certificate, endpointTags []string) []model.Certificate {
	out := make([]model.Certificate, 0)
	for _, c := range allCerts {
		if !c.Enabled {
			continue
		}
		if len(c.TargetTags) == 0 {
			out = append(out, c)
			continue
		}
		for _, t := range c.TargetTags {
			if slices.Contains(endpointTags, t) {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// --- Endpoints ---

func (s *Store) PreRegisterEndpoint(name string, tags []string) (*model.Endpoint, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("endpoint name is required")
	}
	id, err := crypto.RandomHex(12)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tags = normalizeTags(tags)
	tagsJSON, _ := json.Marshal(tags)
	_, err = s.db.Exec(`
		INSERT INTO endpoints(id, name, tags_json, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?)`,
		id, name, string(tagsJSON), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return nil, err
	}
	return s.GetEndpoint(id)
}

func (s *Store) ListEndpoints() ([]model.Endpoint, error) {
	certs, err := s.ListCertificates()
	if err != nil {
		return nil, err
	}
	pollSec := s.GetPollIntervalSeconds()

	rows, err := s.db.Query(`
		SELECT id, name, hostname, os, arch, distro, ip_address, agent_version,
		       tags_json, manifest_version, installed_fps_json, cert_statuses_json,
		       last_error, last_seen_at, last_sync_at, enrolled_at, created_at, updated_at
		FROM endpoints ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	eps := make([]model.Endpoint, 0)
	for rows.Next() {
		ep, err := scanEndpoint(rows)
		if err != nil {
			return nil, err
		}
		computeEndpointStatus(&ep, certs, pollSec)
		eps = append(eps, ep)
	}
	return eps, rows.Err()
}

func (s *Store) GetEndpoint(id string) (*model.Endpoint, error) {
	certs, err := s.ListCertificates()
	if err != nil {
		return nil, err
	}
	pollSec := s.GetPollIntervalSeconds()

	row := s.db.QueryRow(`
		SELECT id, name, hostname, os, arch, distro, ip_address, agent_version,
		       tags_json, manifest_version, installed_fps_json, cert_statuses_json,
		       last_error, last_seen_at, last_sync_at, enrolled_at, created_at, updated_at
		FROM endpoints WHERE id = ?`, id)
	ep, err := scanEndpoint(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	computeEndpointStatus(&ep, certs, pollSec)
	return &ep, nil
}

func (s *Store) AuthenticateEndpoint(endpointID, deviceToken string) (*model.Endpoint, error) {
	if endpointID == "" || deviceToken == "" {
		return nil, ErrNotFound
	}
	var storedHash string
	err := s.db.QueryRow(`SELECT device_token_hash FROM endpoints WHERE id = ?`, endpointID).Scan(&storedHash)
	if errors.Is(err, sql.ErrNoRows) || storedHash == "" {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if storedHash != crypto.HashToken(deviceToken) {
		return nil, ErrNotFound
	}
	return s.GetEndpoint(endpointID)
}

func (s *Store) UpdateEndpointMeta(id string, name *string, tags *[]string) (*model.Endpoint, error) {
	ep, err := s.GetEndpoint(id)
	if err != nil {
		return nil, err
	}
	if name != nil && strings.TrimSpace(*name) != "" {
		ep.Name = strings.TrimSpace(*name)
	}
	if tags != nil {
		ep.Tags = normalizeTags(*tags)
	}
	tagsJSON, _ := json.Marshal(nonNilSlice(ep.Tags))
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = s.db.Exec(`UPDATE endpoints SET name = ?, tags_json = ?, updated_at = ? WHERE id = ?`,
		ep.Name, string(tagsJSON), now, id)
	if err != nil {
		return nil, err
	}
	return s.GetEndpoint(id)
}

func (s *Store) RecordAgentReport(endpointID string, req model.AgentReportRequest, remoteIP string) (*model.Endpoint, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	ip := strings.TrimSpace(req.IPAddress)
	if ip == "" {
		ip = remoteIP
	}
	fpsJSON, _ := json.Marshal(nonNilSlice(req.InstalledFingerprints))
	statuses := req.CertStatuses
	if statuses == nil {
		statuses = []model.CertSyncStatus{}
	}
	statusesJSON, _ := json.Marshal(statuses)

	var lastSyncArg any
	if req.Synced {
		lastSyncArg = now
	}

	if req.Synced {
		_, err := s.db.Exec(`
			UPDATE endpoints SET
				hostname = CASE WHEN ? != '' THEN ? ELSE hostname END,
				os = CASE WHEN ? != '' THEN ? ELSE os END,
				arch = CASE WHEN ? != '' THEN ? ELSE arch END,
				distro = CASE WHEN ? != '' THEN ? ELSE distro END,
				ip_address = CASE WHEN ? != '' THEN ? ELSE ip_address END,
				agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
				manifest_version = ?,
				installed_fps_json = ?,
				cert_statuses_json = ?,
				last_error = ?,
				last_seen_at = ?,
				last_sync_at = ?,
				updated_at = ?
			WHERE id = ?`,
			req.Hostname, req.Hostname,
			req.OS, req.OS,
			req.Arch, req.Arch,
			req.Distro, req.Distro,
			ip, ip,
			req.AgentVersion, req.AgentVersion,
			req.ManifestVersion,
			string(fpsJSON),
			string(statusesJSON),
			req.LastError,
			now,
			lastSyncArg,
			now,
			endpointID,
		)
		if err != nil {
			return nil, err
		}
	} else {
		_, err := s.db.Exec(`
			UPDATE endpoints SET
				hostname = CASE WHEN ? != '' THEN ? ELSE hostname END,
				os = CASE WHEN ? != '' THEN ? ELSE os END,
				arch = CASE WHEN ? != '' THEN ? ELSE arch END,
				distro = CASE WHEN ? != '' THEN ? ELSE distro END,
				ip_address = CASE WHEN ? != '' THEN ? ELSE ip_address END,
				agent_version = CASE WHEN ? != '' THEN ? ELSE agent_version END,
				manifest_version = ?,
				installed_fps_json = ?,
				cert_statuses_json = ?,
				last_error = ?,
				last_seen_at = ?,
				updated_at = ?
			WHERE id = ?`,
			req.Hostname, req.Hostname,
			req.OS, req.OS,
			req.Arch, req.Arch,
			req.Distro, req.Distro,
			ip, ip,
			req.AgentVersion, req.AgentVersion,
			req.ManifestVersion,
			string(fpsJSON),
			string(statusesJSON),
			req.LastError,
			now,
			now,
			endpointID,
		)
		if err != nil {
			return nil, err
		}
	}
	return s.GetEndpoint(endpointID)
}

func (s *Store) DeleteEndpoint(id string) (*model.Endpoint, error) {
	ep, err := s.GetEndpoint(id)
	if err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`DELETE FROM endpoints WHERE id = ?`, id); err != nil {
		return nil, err
	}
	return ep, nil
}

// --- Enrollment Tokens ---

func (s *Store) CreateEnrollmentToken(label, endpointID string, tags []string, ttl time.Duration, maxUses int, createdBy string) (*model.EnrollmentToken, string, error) {
	id, err := crypto.RandomHex(12)
	if err != nil {
		return nil, "", err
	}
	rawToken, err := crypto.RandomToken("trst_enr_")
	if err != nil {
		return nil, "", err
	}
	if label == "" {
		label = "Enrollment Token"
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	tags = normalizeTags(tags)
	tagsJSON, _ := json.Marshal(tags)

	_, err = s.db.Exec(`
		INSERT INTO enrollment_tokens(
			id, label, token_hash, endpoint_id, tags_json, expires_at, max_uses, uses, revoked, created_at, created_by
		) VALUES(?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?)`,
		id, label, crypto.HashToken(rawToken), endpointID, string(tagsJSON),
		exp.Format(time.RFC3339Nano), maxUses, now.Format(time.RFC3339Nano), createdBy,
	)
	if err != nil {
		return nil, "", err
	}

	return &model.EnrollmentToken{
		ID:         id,
		Label:      label,
		EndpointID: endpointID,
		Tags:       tags,
		ExpiresAt:  exp,
		MaxUses:    maxUses,
		Uses:       0,
		Revoked:    false,
		CreatedAt:  now,
		CreatedBy:  createdBy,
	}, rawToken, nil
}

func (s *Store) ListEnrollmentTokens() ([]model.EnrollmentToken, error) {
	rows, err := s.db.Query(`
		SELECT id, label, endpoint_id, tags_json, expires_at, max_uses, uses, revoked, created_at, created_by, last_used_at
		FROM enrollment_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]model.EnrollmentToken, 0)
	for rows.Next() {
		var t model.EnrollmentToken
		var tagsJSON, expStr, createdStr string
		var lastUsed sql.NullString
		var revoked int
		if err := rows.Scan(&t.ID, &t.Label, &t.EndpointID, &tagsJSON, &expStr, &t.MaxUses, &t.Uses, &revoked, &createdStr, &t.CreatedBy, &lastUsed); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tagsJSON), &t.Tags)
		t.Tags = nonNilSlice(t.Tags)
		t.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
		t.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		t.Revoked = revoked != 0
		if lastUsed.Valid && lastUsed.String != "" {
			lu, err := time.Parse(time.RFC3339Nano, lastUsed.String)
			if err == nil {
				t.LastUsedAt = &lu
			}
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) RevokeEnrollmentToken(id string) error {
	res, err := s.db.Exec(`UPDATE enrollment_tokens SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumeEnrollmentAndRegister atomically validates an enrollment token and creates or activates an endpoint.
func (s *Store) ConsumeEnrollmentAndRegister(req model.EnrollRequest, remoteIP string) (*model.Endpoint, string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback()

	var tokID, boundEndpointID, tagsJSON, expStr string
	var maxUses, uses, revoked int
	err = tx.QueryRow(`
		SELECT id, endpoint_id, tags_json, expires_at, max_uses, uses, revoked
		FROM enrollment_tokens WHERE token_hash = ?`, crypto.HashToken(req.Token),
	).Scan(&tokID, &boundEndpointID, &tagsJSON, &expStr, &maxUses, &uses, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", errors.New("invalid enrollment token")
	}
	if err != nil {
		return nil, "", err
	}

	now := time.Now().UTC()
	exp, _ := time.Parse(time.RFC3339Nano, expStr)
	if revoked != 0 {
		return nil, "", errors.New("enrollment token has been revoked")
	}
	if now.After(exp) {
		return nil, "", errors.New("enrollment token has expired")
	}
	if maxUses > 0 && uses >= maxUses {
		return nil, "", errors.New("enrollment token usage limit reached")
	}

	deviceToken, err := crypto.RandomToken("trst_dev_")
	if err != nil {
		return nil, "", err
	}
	deviceTokenHash := crypto.HashToken(deviceToken)
	nowStr := now.Format(time.RFC3339Nano)

	ip := strings.TrimSpace(req.IPAddress)
	if ip == "" {
		ip = remoteIP
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.TrimSpace(req.Hostname)
	}
	if name == "" {
		name = "endpoint-" + ip
	}

	var endpointID string
	if boundEndpointID != "" {
		var existingName string
		err := tx.QueryRow(`SELECT name FROM endpoints WHERE id = ?`, boundEndpointID).Scan(&existingName)
		if err == nil {
			endpointID = boundEndpointID
			_, err = tx.Exec(`
				UPDATE endpoints SET
					hostname = ?, os = ?, arch = ?, distro = ?, ip_address = ?, agent_version = ?,
					device_token_hash = ?, enrolled_at = ?, last_seen_at = ?, updated_at = ?
				WHERE id = ?`,
				req.Hostname, req.OS, req.Arch, req.Distro, ip, req.AgentVersion,
				deviceTokenHash, nowStr, nowStr, nowStr, endpointID,
			)
			if err != nil {
				return nil, "", err
			}
		}
	}

	if endpointID == "" {
		endpointID, err = crypto.RandomHex(12)
		if err != nil {
			return nil, "", err
		}
		var tokenTags []string
		_ = json.Unmarshal([]byte(tagsJSON), &tokenTags)
		tokenTags = normalizeTags(tokenTags)
		normTagsJSON, _ := json.Marshal(tokenTags)

		_, err = tx.Exec(`
			INSERT INTO endpoints(
				id, name, hostname, os, arch, distro, ip_address, agent_version,
				tags_json, device_token_hash, enrolled_at, last_seen_at, created_at, updated_at
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			endpointID, name, req.Hostname, req.OS, req.Arch, req.Distro, ip, req.AgentVersion,
			string(normTagsJSON), deviceTokenHash, nowStr, nowStr, nowStr, nowStr,
		)
		if err != nil {
			return nil, "", err
		}
	}

	if _, err := tx.Exec(`UPDATE enrollment_tokens SET uses = uses + 1, last_used_at = ? WHERE id = ?`, nowStr, tokID); err != nil {
		return nil, "", err
	}

	if err := tx.Commit(); err != nil {
		return nil, "", err
	}

	ep, err := s.GetEndpoint(endpointID)
	if err != nil {
		return nil, "", err
	}
	return ep, deviceToken, nil
}

// --- Audit Logs ---

func (s *Store) LogAudit(actor, action, targetType, targetID, targetName, details, ipAddress string) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.db.Exec(`
		INSERT INTO audit_logs(actor, action, target_type, target_id, target_name, details, ip_address, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		actor, action, targetType, targetID, targetName, details, ipAddress, now,
	)
}

func (s *Store) ListAuditLogs(limit int) ([]model.AuditEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`
		SELECT id, actor, action, target_type, target_id, target_name, details, ip_address, created_at
		FROM audit_logs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	events := make([]model.AuditEvent, 0)
	for rows.Next() {
		var e model.AuditEvent
		var createdStr string
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.TargetType, &e.TargetID, &e.TargetName, &e.Details, &e.IPAddress, &createdStr); err != nil {
			return nil, err
		}
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		events = append(events, e)
	}
	return events, rows.Err()
}

// --- Dashboard Summary ---

func (s *Store) GetDashboardSummary() (*model.DashboardSummary, error) {
	certs, err := s.ListCertificates()
	if err != nil {
		return nil, err
	}
	eps, err := s.ListEndpoints()
	if err != nil {
		return nil, err
	}
	ver, _ := s.GetManifestVersion()
	sum := &model.DashboardSummary{
		TotalEndpoints:      len(eps),
		TotalCertificates:   len(certs),
		ManifestVersion:     ver,
		PollIntervalSeconds: s.GetPollIntervalSeconds(),
	}
	for _, c := range certs {
		if c.Enabled {
			sum.ActiveCertificates++
		}
		if c.Expired {
			sum.ExpiredCertificates++
		} else if c.ExpiringSoon {
			sum.ExpiringSoonCerts++
		}
	}
	for _, ep := range eps {
		switch ep.Status {
		case model.StatusSynced:
			sum.SyncedEndpoints++
		case model.StatusDrifted:
			sum.DriftedEndpoints++
		case model.StatusError:
			sum.ErrorEndpoints++
		case model.StatusOffline:
			sum.OfflineEndpoints++
		case model.StatusPendingEnrollment:
			sum.PendingEndpoints++
		}
	}
	return sum, nil
}

// --- Scanning & Helper Functions ---

type scanner interface {
	Scan(dest ...any) error
}

func scanCertificate(row scanner) (model.Certificate, error) {
	var c model.Certificate
	var nbStr, naStr, createdStr, updatedStr string
	var dnsJSON, ipJSON, tagsJSON string
	var isCA, enabled int
	err := row.Scan(
		&c.ID, &c.Name, &c.Description, &c.PEM, &c.SHA256, &c.SHA1,
		&c.Subject, &c.Issuer, &c.Serial,
		&nbStr, &naStr, &isCA, &dnsJSON, &ipJSON,
		&c.KeyAlgo, &enabled, &tagsJSON, &createdStr, &updatedStr,
	)
	if err != nil {
		return c, err
	}
	c.NotBefore, _ = time.Parse(time.RFC3339Nano, nbStr)
	c.NotAfter, _ = time.Parse(time.RFC3339Nano, naStr)
	c.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	c.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	c.IsCA = isCA != 0
	c.Enabled = enabled != 0
	_ = json.Unmarshal([]byte(dnsJSON), &c.DNSNames)
	_ = json.Unmarshal([]byte(ipJSON), &c.IPAddresses)
	_ = json.Unmarshal([]byte(tagsJSON), &c.TargetTags)
	c.DNSNames = nonNilSlice(c.DNSNames)
	c.IPAddresses = nonNilSlice(c.IPAddresses)
	c.TargetTags = nonNilSlice(c.TargetTags)
	enrichCert(&c)
	return c, nil
}

func scanEndpoint(row scanner) (model.Endpoint, error) {
	var ep model.Endpoint
	var tagsJSON, fpsJSON, statusesJSON string
	var lastSeen, lastSync, enrolled sql.NullString
	var createdStr, updatedStr string
	err := row.Scan(
		&ep.ID, &ep.Name, &ep.Hostname, &ep.OS, &ep.Arch, &ep.Distro,
		&ep.IPAddress, &ep.AgentVersion, &tagsJSON, &ep.ManifestVersion,
		&fpsJSON, &statusesJSON, &ep.LastError,
		&lastSeen, &lastSync, &enrolled, &createdStr, &updatedStr,
	)
	if err != nil {
		return ep, err
	}
	_ = json.Unmarshal([]byte(tagsJSON), &ep.Tags)
	_ = json.Unmarshal([]byte(fpsJSON), &ep.InstalledFingerprints)
	_ = json.Unmarshal([]byte(statusesJSON), &ep.CertStatuses)
	ep.Tags = nonNilSlice(ep.Tags)
	ep.InstalledFingerprints = nonNilSlice(ep.InstalledFingerprints)
	if ep.CertStatuses == nil {
		ep.CertStatuses = []model.CertSyncStatus{}
	}
	if lastSeen.Valid && lastSeen.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastSeen.String); err == nil {
			ep.LastSeenAt = &t
		}
	}
	if lastSync.Valid && lastSync.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastSync.String); err == nil {
			ep.LastSyncAt = &t
		}
	}
	if enrolled.Valid && enrolled.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, enrolled.String); err == nil {
			ep.EnrolledAt = &t
		}
	}
	ep.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
	ep.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updatedStr)
	return ep, nil
}

func enrichCert(c *model.Certificate) {
	now := time.Now().UTC()
	c.Expired = now.After(c.NotAfter)
	c.ExpiringSoon = !c.Expired && c.NotAfter.Sub(now) <= 30*24*time.Hour
}

func computeEndpointStatus(ep *model.Endpoint, allCerts []model.Certificate, pollIntervalSec int) {
	desired := DesiredCertsForEndpoint(allCerts, ep.Tags)
	ep.ExpectedCount = len(desired)

	installedSet := make(map[string]struct{}, len(ep.InstalledFingerprints))
	for _, fp := range ep.InstalledFingerprints {
		installedSet[strings.ToLower(fp)] = struct{}{}
	}
	desiredSet := make(map[string]struct{}, len(desired))
	matched := 0
	for _, c := range desired {
		fp := strings.ToLower(c.SHA256)
		desiredSet[fp] = struct{}{}
		if _, ok := installedSet[fp]; ok {
			matched++
		}
	}
	ep.InstalledCount = matched

	if ep.EnrolledAt == nil {
		ep.Status = model.StatusPendingEnrollment
		ep.Online = false
		return
	}

	offlineThreshold := time.Duration(pollIntervalSec*3) * time.Second
	if offlineThreshold < 90*time.Second {
		offlineThreshold = 90 * time.Second
	}
	// Mobile platforms (Android WorkManager / iOS background refresh) enforce a 15-minute
	// minimum periodic interval, so allow up to 3 cycles (45m) before marking offline.
	if strings.EqualFold(ep.OS, "android") || strings.EqualFold(ep.OS, "ios") {
		if offlineThreshold < 45*time.Minute {
			offlineThreshold = 45 * time.Minute
		}
	}
	if ep.LastSeenAt != nil && time.Since(*ep.LastSeenAt) <= offlineThreshold {
		ep.Online = true
	} else {
		ep.Online = false
	}

	if !ep.Online {
		ep.Status = model.StatusOffline
		return
	}

	hasCertErr := ep.LastError != ""
	for _, cs := range ep.CertStatuses {
		if cs.State == "error" {
			hasCertErr = true
			break
		}
	}
	if hasCertErr {
		ep.Status = model.StatusError
		return
	}

	// Verify exact match (no missing certs and no extra stale managed certs).
	extraManaged := false
	for fp := range installedSet {
		if _, ok := desiredSet[fp]; !ok {
			extraManaged = true
			break
		}
	}
	if matched == len(desired) && !extraManaged {
		ep.Status = model.StatusSynced
	} else {
		ep.Status = model.StatusDrifted
	}
}

func normalizeTags(tags []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
