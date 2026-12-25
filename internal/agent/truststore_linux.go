//go:build linux

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"truster/internal/certutil"
	"truster/internal/model"
)

type linuxTrustStore struct {
	backendName string
	anchorDir   string
	ext         string
	refreshCmd  []string
	fallbackCmd []string
	statePath   string
}

// NewPlatformTrustStore detects the Linux distro trust store backend.
func NewPlatformTrustStore(stateDir string) (TrustStore, error) {
	statePath := filepath.Join(stateDir, "state.json")

	// 1. Arch / Manjaro (p11-kit)
	if dirExists("/etc/ca-certificates/trust-source/anchors") {
		if _, err := exec.LookPath("update-ca-trust"); err == nil {
			return &linuxTrustStore{
				backendName: "linux-arch (update-ca-trust)",
				anchorDir:   "/etc/ca-certificates/trust-source/anchors",
				ext:         ".crt",
				refreshCmd:  []string{"update-ca-trust"},
				statePath:   statePath,
			}, nil
		}
		if _, err := exec.LookPath("trust"); err == nil {
			return &linuxTrustStore{
				backendName: "linux-arch (p11-kit trust)",
				anchorDir:   "/etc/ca-certificates/trust-source/anchors",
				ext:         ".crt",
				refreshCmd:  []string{"trust", "extract-compat"},
				statePath:   statePath,
			}, nil
		}
	}

	// 2. RHEL / Fedora / CentOS / Rocky / Alma
	if dirExists("/etc/pki/ca-trust/source/anchors") {
		if _, err := exec.LookPath("update-ca-trust"); err == nil {
			return &linuxTrustStore{
				backendName: "linux-rhel (update-ca-trust)",
				anchorDir:   "/etc/pki/ca-trust/source/anchors",
				ext:         ".pem",
				refreshCmd:  []string{"update-ca-trust", "extract"},
				statePath:   statePath,
			}, nil
		}
	}

	// 3. openSUSE / SLES
	if dirExists("/etc/pki/trust/anchors") {
		if _, err := exec.LookPath("update-ca-certificates"); err == nil {
			return &linuxTrustStore{
				backendName: "linux-suse (update-ca-certificates)",
				anchorDir:   "/etc/pki/trust/anchors",
				ext:         ".pem",
				refreshCmd:  []string{"update-ca-certificates"},
				statePath:   statePath,
			}, nil
		}
	}

	// 4. Debian / Ubuntu / Raspberry Pi OS / Alpine
	if _, err := exec.LookPath("update-ca-certificates"); err == nil {
		return &linuxTrustStore{
			backendName: "linux-debian (update-ca-certificates)",
			anchorDir:   "/usr/local/share/ca-certificates",
			ext:         ".crt",
			refreshCmd:  []string{"update-ca-certificates", "--fresh"},
			fallbackCmd: []string{"update-ca-certificates"},
			statePath:   statePath,
		}, nil
	}

	return nil, fmt.Errorf("no supported Linux trust store tool found (expected update-ca-certificates, update-ca-trust, or trust)")
}

func (l *linuxTrustStore) Name() string {
	return l.backendName
}

func (l *linuxTrustStore) certPath(sha256 string) string {
	prefix := sha256
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	return filepath.Join(l.anchorDir, fmt.Sprintf("truster-%s%s", strings.ToLower(prefix), l.ext))
}

func (l *linuxTrustStore) ListManaged() ([]string, error) {
	entries, err := os.ReadDir(l.anchorDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}

	seen := make(map[string]struct{})
	fps := make([]string, 0)
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "truster-") {
			continue
		}
		fullPath := filepath.Join(l.anchorDir, e.Name())
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		parsed, err := certutil.ParseCertificate(raw)
		if err != nil {
			continue
		}
		if _, ok := seen[parsed.SHA256]; !ok {
			seen[parsed.SHA256] = struct{}{}
			fps = append(fps, parsed.SHA256)
		}
	}
	return fps, nil
}

// SyncBrowsers reconciles Linux browser NSS databases (Chrome/Chromium/Brave/Edge/Firefox)
// and /etc/firefox/policies/policies.json against the desired certificates, healing any drift.
func (l *linuxTrustStore) SyncBrowsers(desired []model.ManifestCert) (bool, error) {
	changed := false
	var errs []string

	desiredPaths := make([]string, 0, len(desired))
	desiredNicks := make(map[string]struct{}, len(desired))

	var dbs []nssDatabase
	dbNicks := make(map[string]map[string]struct{})
	if hasCertutil() {
		dbs = discoverNSSDatabases()
		for _, db := range dbs {
			dbNicks[db.dir] = listTrusterNicknamesInDB(db)
		}
	}

	for _, mc := range desired {
		fp := strings.ToLower(mc.SHA256)
		target := l.certPath(fp)
		desiredPaths = append(desiredPaths, target)
		desiredNicks[nssNickname(fp)] = struct{}{}

		if !isSyncedInAllNSS(fp, dbs, dbNicks) {
			if err := installCertIntoAllNSS(mc, target); err != nil {
				errs = append(errs, err.Error())
			} else {
				changed = true
			}
		}
		if !isSyncedInFirefoxPolicy(target) {
			changed = true
		}
	}

	// Prune any stale truster-* nicknames from NSS databases.
	for _, db := range dbs {
		for nick := range dbNicks[db.dir] {
			if _, wanted := desiredNicks[nick]; !wanted {
				_, _ = runCertutilAsUser(db, "-D", "-n", nick, "-d", "sql:"+db.dir)
				changed = true
			}
		}
	}

	if hasFirefoxInstalled() {
		if err := syncFirefoxPolicy(l.anchorDir, desiredPaths); err != nil {
			errs = append(errs, err.Error())
		}
	}

	if len(errs) > 0 {
		return changed, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return changed, nil
}

func (l *linuxTrustStore) Install(cert model.ManifestCert) error {
	if err := os.MkdirAll(l.anchorDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", l.anchorDir, err)
	}
	target := l.certPath(cert.SHA256)
	if err := os.WriteFile(target, []byte(cert.PEM), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", target, err)
	}

	if err := installCertIntoAllNSS(cert, target); err != nil {
		return fmt.Errorf("sync browser NSS store: %w", err)
	}

	st, err := loadLocalState(l.statePath)
	if err == nil {
		st.Managed[strings.ToLower(cert.SHA256)] = ManagedEntry{
			Name:        cert.Name,
			SHA256:      strings.ToLower(cert.SHA256),
			SHA1:        strings.ToLower(cert.SHA1),
			FilePath:    target,
			IsCA:        cert.IsCA,
			InstalledAt: time.Now().UTC(),
		}
		_ = saveLocalState(l.statePath, st)
	}
	return nil
}

func (l *linuxTrustStore) Remove(sha256 string) error {
	fp := strings.ToLower(sha256)
	removed := false

	removeCertFromAllNSS(fp)

	// Check state first
	st, err := loadLocalState(l.statePath)
	if err == nil {
		if entry, ok := st.Managed[fp]; ok && entry.FilePath != "" {
			if err := os.Remove(entry.FilePath); err == nil || os.IsNotExist(err) {
				removed = true
			}
			delete(st.Managed, fp)
			_ = saveLocalState(l.statePath, st)
		}
	}

	// Also remove by deterministic filename in case state.json was absent
	target := l.certPath(fp)
	if err := os.Remove(target); err == nil {
		removed = true
	} else if !os.IsNotExist(err) && !removed {
		return fmt.Errorf("remove %s: %w", target, err)
	}

	// Scan anchorDir in case any truster-* file matches this fingerprint with another name
	if entries, err := os.ReadDir(l.anchorDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), "truster-") {
				continue
			}
			full := filepath.Join(l.anchorDir, e.Name())
			raw, rerr := os.ReadFile(full)
			if rerr != nil {
				continue
			}
			if parsed, perr := certutil.ParseCertificate(raw); perr == nil && strings.EqualFold(parsed.SHA256, fp) {
				_ = os.Remove(full)
			}
		}
	}
	return nil
}

func (l *linuxTrustStore) Refresh() error {
	// Collect active Truster anchor files to keep Firefox policy and NSS databases clean.
	desiredPaths := make([]string, 0)
	desiredNicks := make(map[string]struct{})
	if entries, err := os.ReadDir(l.anchorDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), "truster-") {
				continue
			}
			full := filepath.Join(l.anchorDir, e.Name())
			raw, rerr := os.ReadFile(full)
			if rerr != nil {
				continue
			}
			if parsed, perr := certutil.ParseCertificate(raw); perr == nil {
				desiredPaths = append(desiredPaths, full)
				desiredNicks[nssNickname(parsed.SHA256)] = struct{}{}
			}
		}
	}

	pruneStaleNSSCerts(desiredNicks)
	if err := syncFirefoxPolicy(l.anchorDir, desiredPaths); err != nil {
		return fmt.Errorf("sync firefox policy: %w", err)
	}

	out, err := exec.Command(l.refreshCmd[0], l.refreshCmd[1:]...).CombinedOutput()
	if err != nil {
		if len(l.fallbackCmd) > 0 {
			out2, err2 := exec.Command(l.fallbackCmd[0], l.fallbackCmd[1:]...).CombinedOutput()
			if err2 == nil {
				return nil
			}
			return fmt.Errorf("%s failed: %v (%s)", strings.Join(l.fallbackCmd, " "), err2, strings.TrimSpace(string(out2)))
		}
		return fmt.Errorf("%s failed: %v (%s)", strings.Join(l.refreshCmd, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func dirExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}
