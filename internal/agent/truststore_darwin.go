//go:build darwin

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"truster/internal/model"
)

const macSystemKeychain = "/Library/Keychains/System.keychain"

type darwinTrustStore struct {
	statePath string
	certsDir  string
}

// NewPlatformTrustStore returns the macOS System.keychain trust store implementation.
func NewPlatformTrustStore(stateDir string) (TrustStore, error) {
	return &darwinTrustStore{
		statePath: filepath.Join(stateDir, "state.json"),
		certsDir:  filepath.Join(stateDir, "certs"),
	}, nil
}

func (d *darwinTrustStore) Name() string {
	return "macos-system-keychain"
}

func (d *darwinTrustStore) ListManaged() ([]string, error) {
	st, err := loadLocalState(d.statePath)
	if err != nil {
		return nil, err
	}
	if len(st.Managed) == 0 {
		return []string{}, nil
	}

	// Query System.keychain SHA-256 and SHA-1 hashes to detect manual removal (drift).
	out, err := exec.Command("security", "find-certificate", "-a", "-Z", macSystemKeychain).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("query macOS keychain: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	keychainDump := strings.ToLower(string(out))

	present := make([]string, 0, len(st.Managed))
	for fp, entry := range st.Managed {
		if strings.Contains(keychainDump, strings.ToLower(entry.SHA256)) ||
			(entry.SHA1 != "" && strings.Contains(keychainDump, strings.ToLower(entry.SHA1))) {
			present = append(present, fp)
		}
	}
	return present, nil
}

func (d *darwinTrustStore) Install(cert model.ManifestCert) error {
	if err := os.MkdirAll(d.certsDir, 0o755); err != nil {
		return err
	}
	prefix := cert.SHA256
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	certPath := filepath.Join(d.certsDir, fmt.Sprintf("truster-%s.pem", strings.ToLower(prefix)))
	if err := os.WriteFile(certPath, []byte(cert.PEM), 0o644); err != nil {
		return err
	}

	// Use trustRoot for CA certs and trustAsRoot for self-signed leaf certificates.
	resultType := "trustRoot"
	if !cert.IsCA {
		resultType = "trustAsRoot"
	}

	out, err := exec.Command("security", "add-trusted-cert", "-d", "-r", resultType, "-k", macSystemKeychain, certPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("security add-trusted-cert failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	st, err := loadLocalState(d.statePath)
	if err != nil {
		st = &LocalState{Managed: make(map[string]ManagedEntry)}
	}
	st.Managed[strings.ToLower(cert.SHA256)] = ManagedEntry{
		Name:        cert.Name,
		SHA256:      strings.ToLower(cert.SHA256),
		SHA1:        strings.ToLower(cert.SHA1),
		FilePath:    certPath,
		IsCA:        cert.IsCA,
		InstalledAt: time.Now().UTC(),
	}
	return saveLocalState(d.statePath, st)
}

func (d *darwinTrustStore) Remove(sha256 string) error {
	fp := strings.ToLower(sha256)
	st, err := loadLocalState(d.statePath)
	if err != nil {
		return err
	}
	entry, ok := st.Managed[fp]
	if !ok {
		return nil
	}

	if entry.FilePath != "" {
		_, _ = exec.Command("security", "remove-trusted-cert", "-d", entry.FilePath).CombinedOutput()
	}
	if entry.SHA1 != "" {
		out, err := exec.Command("security", "delete-certificate", "-Z", strings.ToUpper(entry.SHA1), macSystemKeychain).CombinedOutput()
		if err != nil && !strings.Contains(strings.ToLower(string(out)), "could not be found") {
			return fmt.Errorf("security delete-certificate failed: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	if entry.FilePath != "" {
		_ = os.Remove(entry.FilePath)
	}

	delete(st.Managed, fp)
	return saveLocalState(d.statePath, st)
}

func (d *darwinTrustStore) Refresh() error {
	// System.keychain trust changes apply immediately on macOS.
	return nil
}
