//go:build linux

package agent

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"truster/internal/model"
)

type nssDatabase struct {
	dir  string
	home string
	uid  uint32
	gid  uint32
}

const firefoxPolicyPath = "/etc/firefox/policies/policies.json"

func hasCertutil() bool {
	_, err := exec.LookPath("certutil")
	return err == nil
}

func nssNickname(sha256 string) string {
	prefix := strings.ToLower(sha256)
	if len(prefix) > 16 {
		prefix = prefix[:16]
	}
	return "truster-" + prefix
}

// discoverNSSDatabases locates Chrome/Chromium/Brave/Edge (~/.pki/nssdb) and
// Firefox profile cert9.db directories across all local user accounts.
func discoverNSSDatabases() []nssDatabase {
	homes := discoverLocalUserHomes()
	seen := make(map[string]struct{})
	var dbs []nssDatabase

	addIfValid := func(dir, home string, uid, gid uint32) {
		dir = filepath.Clean(dir)
		if _, ok := seen[dir]; ok {
			return
		}
		if _, err := os.Stat(filepath.Join(dir, "cert9.db")); err != nil {
			return
		}
		// Prefer actual directory ownership on disk for privilege dropping.
		if fi, err := os.Stat(dir); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				uid = st.Uid
				gid = st.Gid
			}
		}
		seen[dir] = struct{}{}
		dbs = append(dbs, nssDatabase{dir: dir, home: home, uid: uid, gid: gid})
	}

	for _, u := range homes {
		// 1. Chrome / Chromium / Brave / Edge / Vivaldi shared user NSS DB
		nssDir := filepath.Join(u.home, ".pki", "nssdb")
		if _, err := os.Stat(filepath.Join(nssDir, "cert9.db")); err != nil {
			// If a Chromium-based browser profile exists but ~/.pki/nssdb wasn't initialized yet, initialize it as that user.
			if hasChromiumProfile(u.home) && hasCertutil() {
				_ = initUserNSSDB(nssDir, u.home, u.uid, u.gid)
			}
		}
		addIfValid(nssDir, u.home, u.uid, u.gid)

		// 2. Firefox profiles (classic, XDG ~/.config/mozilla, Snap, Flatpak)
		ffRoots := []string{
			filepath.Join(u.home, ".mozilla", "firefox"),
			filepath.Join(u.home, ".config", "mozilla", "firefox"),
			filepath.Join(u.home, "snap", "firefox", "common", ".mozilla", "firefox"),
			filepath.Join(u.home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox"),
			filepath.Join(u.home, ".var", "app", "org.mozilla.firefox", ".config", "mozilla", "firefox"),
		}
		for _, root := range ffRoots {
			matches, err := filepath.Glob(filepath.Join(root, "*", "cert9.db"))
			if err != nil {
				continue
			}
			for _, m := range matches {
				addIfValid(filepath.Dir(m), u.home, u.uid, u.gid)
			}
		}
	}

	return dbs
}

type localUser struct {
	home string
	uid  uint32
	gid  uint32
}

func discoverLocalUserHomes() []localUser {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil
	}
	defer f.Close()

	seenHomes := make(map[string]struct{})
	var users []localUser
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 7 {
			continue
		}
		uid64, err1 := strconv.ParseUint(parts[2], 10, 32)
		gid64, err2 := strconv.ParseUint(parts[3], 10, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		home := filepath.Clean(parts[5])
		// Include root and interactive human accounts (UID >= 1000, excluding nobody=65534).
		if uid64 != 0 && (uid64 < 1000 || uid64 >= 65534) {
			continue
		}
		if home == "/" || home == "/nonexistent" || home == "/dev/null" {
			continue
		}
		if _, dup := seenHomes[home]; dup {
			continue
		}
		if !dirExists(home) {
			continue
		}
		seenHomes[home] = struct{}{}
		users = append(users, localUser{home: home, uid: uint32(uid64), gid: uint32(gid64)})
	}
	return users
}

func hasChromiumProfile(home string) bool {
	candidates := []string{
		filepath.Join(home, ".config", "google-chrome"),
		filepath.Join(home, ".config", "chromium"),
		filepath.Join(home, ".config", "BraveSoftware"),
		filepath.Join(home, ".config", "microsoft-edge"),
		filepath.Join(home, ".config", "vivaldi"),
	}
	for _, c := range candidates {
		if dirExists(c) {
			return true
		}
	}
	return false
}

func initUserNSSDB(nssDir, home string, uid, gid uint32) error {
	if err := os.MkdirAll(nssDir, 0o700); err != nil {
		return err
	}
	if os.Geteuid() == 0 && uid != 0 {
		_ = os.Chown(filepath.Dir(nssDir), int(uid), int(gid))
		_ = os.Chown(nssDir, int(uid), int(gid))
	}
	_, err := runCertutilAsUser(nssDatabase{dir: nssDir, home: home, uid: uid, gid: gid},
		"-d", "sql:"+nssDir, "-N", "--empty-password")
	return err
}

// runCertutilAsUser runs NSS certutil while dropping privileges to the database owner's UID/GID
// so cert9.db ownership/permissions are preserved and symlink attacks against root are prevented.
func runCertutilAsUser(db nssDatabase, args ...string) (string, error) {
	cmd := exec.Command("certutil", args...)
	cmd.Env = []string{
		"HOME=" + db.home,
		"PATH=" + os.Getenv("PATH"),
	}
	if os.Geteuid() == 0 && db.uid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{
				Uid: db.uid,
				Gid: db.gid,
			},
		}
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func listTrusterNicknamesInDB(db nssDatabase) map[string]struct{} {
	nicks := make(map[string]struct{})
	out, err := runCertutilAsUser(db, "-L", "-d", "sql:"+db.dir)
	if err != nil {
		return nicks
	}
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "truster-") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 {
			nicks[fields[0]] = struct{}{}
		}
	}
	return nicks
}

func installCertIntoAllNSS(cert model.ManifestCert, certFilePath string) error {
	if !hasCertutil() {
		return nil
	}
	dbs := discoverNSSDatabases()
	if len(dbs) == 0 {
		return nil
	}

	nick := nssNickname(cert.SHA256)
	trustFlags := "C,,"
	if !cert.IsCA {
		trustFlags = "P,,"
	}

	var errs []string
	for _, db := range dbs {
		// Remove existing nickname first so trust flags / updated certs apply cleanly.
		_, _ = runCertutilAsUser(db, "-D", "-n", nick, "-d", "sql:"+db.dir)
		out, err := runCertutilAsUser(db, "-A", "-n", nick, "-t", trustFlags, "-i", certFilePath, "-d", "sql:"+db.dir)
		if err != nil {
			errs = append(errs, fmt.Sprintf("nss(%s): %v (%s)", db.dir, err, strings.TrimSpace(out)))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

func removeCertFromAllNSS(sha256 string) {
	if !hasCertutil() {
		return
	}
	nick := nssNickname(sha256)
	for _, db := range discoverNSSDatabases() {
		_, _ = runCertutilAsUser(db, "-D", "-n", nick, "-d", "sql:"+db.dir)
	}
}

// pruneStaleNSSCerts deletes any truster-* nicknames from NSS DBs that are not in desiredNicknames.
func pruneStaleNSSCerts(desiredNicknames map[string]struct{}) {
	if !hasCertutil() {
		return
	}
	for _, db := range discoverNSSDatabases() {
		existing := listTrusterNicknamesInDB(db)
		for nick := range existing {
			if _, ok := desiredNicknames[nick]; !ok {
				_, _ = runCertutilAsUser(db, "-D", "-n", nick, "-d", "sql:"+db.dir)
			}
		}
	}
}

// isSyncedInAllNSS verifies that the certificate nickname is present in every discovered browser NSS DB.
func isSyncedInAllNSS(sha256 string, dbs []nssDatabase, dbNicks map[string]map[string]struct{}) bool {
	if len(dbs) == 0 {
		return true
	}
	nick := nssNickname(sha256)
	for _, db := range dbs {
		if _, ok := dbNicks[db.dir][nick]; !ok {
			return false
		}
	}
	return true
}

func hasFirefoxInstalled() bool {
	if _, err := exec.LookPath("firefox"); err == nil {
		return true
	}
	for _, p := range []string{"/usr/lib/firefox", "/usr/lib64/firefox", "/snap/firefox", "/etc/firefox"} {
		if dirExists(p) {
			return true
		}
	}
	return false
}

// syncFirefoxPolicy updates /etc/firefox/policies/policies.json safely, preserving any
// existing policies and non-Truster certificates while keeping Truster cert paths in sync.
func syncFirefoxPolicy(anchorDir string, managedCertPaths []string) error {
	if !hasFirefoxInstalled() {
		return nil
	}

	root := make(map[string]any)
	if raw, err := os.ReadFile(firefoxPolicyPath); err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			log.Printf("warning: existing %s is not valid JSON; skipping overwrite: %v", firefoxPolicyPath, err)
			return nil
		}
	}

	policies, ok := root["policies"].(map[string]any)
	if !ok || policies == nil {
		policies = make(map[string]any)
		root["policies"] = policies
	}
	certsObj, ok := policies["Certificates"].(map[string]any)
	if !ok || certsObj == nil {
		certsObj = make(map[string]any)
		policies["Certificates"] = certsObj
	}

	certsObj["ImportEnterpriseRoots"] = true

	// Preserve non-Truster Install entries and replace Truster-managed entries cleanly.
	var preserved []string
	if existingInstall, ok := certsObj["Install"].([]any); ok {
		for _, item := range existingInstall {
			if s, ok := item.(string); ok {
				if !strings.HasPrefix(filepath.Base(s), "truster-") {
					preserved = append(preserved, s)
				}
			}
		}
	}

	sortedManaged := make([]string, len(managedCertPaths))
	copy(sortedManaged, managedCertPaths)
	slices.Sort(sortedManaged)
	combined := append(preserved, sortedManaged...)
	certsObj["Install"] = combined

	_ = anchorDir // documented for clarity
	if err := os.MkdirAll(filepath.Dir(firefoxPolicyPath), 0o755); err != nil {
		return fmt.Errorf("mkdir firefox policy dir: %w", err)
	}
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(firefoxPolicyPath, append(out, '\n'), 0o644)
}

func isSyncedInFirefoxPolicy(certPath string) bool {
	if !hasFirefoxInstalled() {
		return true
	}
	raw, err := os.ReadFile(firefoxPolicyPath)
	if err != nil {
		return false
	}
	var root struct {
		Policies struct {
			Certificates struct {
				Install []string `json:"Install"`
			} `json:"Certificates"`
		} `json:"policies"`
	}
	if err := json.Unmarshal(raw, &root); err != nil {
		return true // don't cause infinite drift loop on invalid user-managed JSON
	}
	return slices.Contains(root.Policies.Certificates.Install, certPath)
}
