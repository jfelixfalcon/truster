//go:build windows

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

type windowsTrustStore struct {
	statePath string
	certsDir  string
}

// NewPlatformTrustStore returns the Windows LocalMachine\Root store implementation.
func NewPlatformTrustStore(stateDir string) (TrustStore, error) {
	return &windowsTrustStore{
		statePath: filepath.Join(stateDir, "state.json"),
		certsDir:  filepath.Join(stateDir, "certs"),
	}, nil
}

func (w *windowsTrustStore) Name() string {
	return `windows-localmachine-root`
}

func (w *windowsTrustStore) ListManaged() ([]string, error) {
	st, err := loadLocalState(w.statePath)
	if err != nil {
		return nil, err
	}
	if len(st.Managed) == 0 {
		return []string{}, nil
	}

	// Read actual thumbprints (SHA-1) from Cert:\LocalMachine\Root to detect drift.
	script := `
$ErrorActionPreference = 'Stop'
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')
$store.Open('ReadOnly')
try {
    $store.Certificates | ForEach-Object { $_.Thumbprint }
} finally {
    $store.Close()
}
`
	out, err := runPowerShell(script, nil)
	if err != nil {
		return nil, fmt.Errorf("list windows Root store: %w", err)
	}

	thumbprints := make(map[string]struct{})
	for _, line := range strings.Split(out, "\n") {
		tp := strings.ToLower(strings.TrimSpace(line))
		if tp != "" {
			thumbprints[tp] = struct{}{}
		}
	}

	present := make([]string, 0, len(st.Managed))
	for fp, entry := range st.Managed {
		if _, ok := thumbprints[strings.ToLower(entry.SHA1)]; ok {
			present = append(present, fp)
		}
	}
	return present, nil
}

func (w *windowsTrustStore) Install(cert model.ManifestCert) error {
	if err := os.MkdirAll(w.certsDir, 0o755); err != nil {
		return err
	}
	prefix := cert.SHA256
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	certPath := filepath.Join(w.certsDir, fmt.Sprintf("truster-%s.cer", strings.ToLower(prefix)))
	if err := os.WriteFile(certPath, []byte(cert.PEM), 0o644); err != nil {
		return err
	}

	script := `
$ErrorActionPreference = 'Stop'
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($env:TRUSTER_CERT_PATH)
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')
$store.Open('ReadWrite')
try {
    $existing = $store.Certificates.Find('FindByThumbprint', $cert.Thumbprint, $false)
    if ($existing.Count -eq 0) {
        $store.Add($cert)
    }
} finally {
    $store.Close()
}
`
	if _, err := runPowerShell(script, []string{"TRUSTER_CERT_PATH=" + certPath}); err != nil {
		return fmt.Errorf("install windows cert: %w", err)
	}

	st, err := loadLocalState(w.statePath)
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
	return saveLocalState(w.statePath, st)
}

func (w *windowsTrustStore) Remove(sha256 string) error {
	fp := strings.ToLower(sha256)
	st, err := loadLocalState(w.statePath)
	if err != nil {
		return err
	}
	entry, ok := st.Managed[fp]
	if !ok {
		return nil
	}

	if entry.SHA1 != "" {
		script := `
$ErrorActionPreference = 'Stop'
$store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root','LocalMachine')
$store.Open('ReadWrite')
try {
    $matches = $store.Certificates.Find('FindByThumbprint', $env:TRUSTER_THUMBPRINT, $false)
    foreach ($c in $matches) {
        $store.Remove($c)
    }
} finally {
    $store.Close()
}
`
		if _, err := runPowerShell(script, []string{"TRUSTER_THUMBPRINT=" + strings.ToUpper(entry.SHA1)}); err != nil {
			return fmt.Errorf("remove windows cert: %w", err)
		}
	}
	if entry.FilePath != "" {
		_ = os.Remove(entry.FilePath)
	}
	delete(st.Managed, fp)
	return saveLocalState(w.statePath, st)
}

func (w *windowsTrustStore) Refresh() error {
	// Windows LocalMachine\Root updates apply immediately.
	return nil
}

func runPowerShell(script string, extraEnv []string) (string, error) {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script)
	cmd.Env = append(os.Environ(), extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
