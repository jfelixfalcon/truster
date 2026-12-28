package dnsbind

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"truster/internal/model"
)

var (
	ErrZoneNotFound   = errors.New("zone not found")
	ErrZoneExists     = errors.New("zone already exists")
	ErrRecordNotFound = errors.New("record not found")
	ErrZoneReadOnly   = errors.New("zone is not a writable primary/master zone")
)

// Manager performs serialized, validated read/write operations against local BIND9 configs and zones.
type Manager struct {
	mu sync.Mutex
}

// NewManager creates a BIND9 manager.
func NewManager() *Manager {
	return &Manager{}
}

// GetStatus inspects BIND9 config paths, permissions, binaries, and live `rndc status`.
func (m *Manager) GetStatus(ctx context.Context, cfg model.DNSConfig) model.DNSStatus {
	cfg = NormalizeConfig(cfg)
	st := model.DNSStatus{
		Enabled:       cfg.Enabled,
		ServerHost:    cfg.ServerHost,
		NamedConfPath: cfg.NamedConfPath,
		ZonesDir:      cfg.ZonesDir,
		Warnings:      []string{},
	}

	if info, err := os.Stat(cfg.NamedConfPath); err == nil && !info.IsDir() {
		st.NamedConfExists = true
		st.NamedConfWritable = isFileWritable(cfg.NamedConfPath)
		if !st.NamedConfWritable {
			st.Warnings = append(st.Warnings, fmt.Sprintf("%s is not writable by truster (run deploy/setup-bind-permissions.sh)", cfg.NamedConfPath))
		}
	} else {
		st.Warnings = append(st.Warnings, fmt.Sprintf("BIND9 zone config %s not found", cfg.NamedConfPath))
	}

	if info, err := os.Stat(cfg.ZonesDir); err == nil && info.IsDir() {
		st.ZonesDirExists = true
		st.ZonesDirWritable = isDirWritable(cfg.ZonesDir)
		if !st.ZonesDirWritable {
			st.Warnings = append(st.Warnings, fmt.Sprintf("Zones directory %s is not writable by truster", cfg.ZonesDir))
		}
	} else {
		st.Warnings = append(st.Warnings, fmt.Sprintf("Zones directory %s does not exist", cfg.ZonesDir))
	}

	if _, err := resolveBin(cfg.NamedCheckZoneBin); err == nil {
		st.CheckZoneAvailable = true
	} else {
		st.Warnings = append(st.Warnings, fmt.Sprintf("%s binary not found in PATH", cfg.NamedCheckZoneBin))
	}
	if _, err := resolveBin(cfg.NamedCheckConfBin); err == nil {
		st.CheckConfAvailable = true
	} else {
		st.Warnings = append(st.Warnings, fmt.Sprintf("%s binary not found in PATH", cfg.NamedCheckConfBin))
	}

	if rndcPath, err := resolveBin(cfg.RNDCBin); err == nil {
		st.RNDCAvailable = true
		if !cfg.SkipRNDC {
			out, err := runCommand(ctx, 5*time.Second, rndcPath, "status")
			if err != nil {
				st.RNDCStatus = strings.TrimSpace(out)
				if st.RNDCStatus == "" {
					st.RNDCStatus = err.Error()
				}
				st.Warnings = append(st.Warnings, "rndc status failed — ensure truster is in the bind group and /etc/bind/rndc.key is group-readable")
			} else {
				st.BindHealthy = true
				st.RNDCStatus = strings.TrimSpace(out)
			}
		} else {
			st.RNDCStatus = "rndc execution skipped by configuration"
		}
	} else if !cfg.SkipRNDC {
		st.RNDCStatus = fmt.Sprintf("%s binary not found", cfg.RNDCBin)
		st.Warnings = append(st.Warnings, fmt.Sprintf("%s binary not found in PATH", cfg.RNDCBin))
	}

	if zones, err := ParseNamedConf(cfg.NamedConfPath); err == nil {
		st.ZoneCount = len(zones)
	}
	return st
}

// ListZones returns summaries for all zones defined in NamedConfPath (and its includes).
func (m *Manager) ListZones(cfg model.DNSConfig) ([]model.DNSZoneSummary, error) {
	cfg = NormalizeConfig(cfg)
	decls, err := ParseNamedConf(cfg.NamedConfPath)
	if err != nil {
		if os.IsNotExist(err) {
			return []model.DNSZoneSummary{}, nil
		}
		return nil, fmt.Errorf("parse %s: %w", cfg.NamedConfPath, err)
	}

	out := make([]model.DNSZoneSummary, 0, len(decls))
	for _, d := range decls {
		summary := buildZoneSummary(d)
		out = append(out, summary)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Reverse != out[j].Reverse {
			return !out[i].Reverse
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// GetZone loads full structured records and raw zone file content for a single zone.
func (m *Manager) GetZone(cfg model.DNSConfig, zoneName string) (*model.DNSZoneDetail, error) {
	cfg = NormalizeConfig(cfg)
	clean, err := ValidateZoneName(zoneName)
	if err != nil {
		return nil, err
	}
	decl, err := findZoneDecl(cfg.NamedConfPath, clean)
	if err != nil {
		return nil, err
	}

	detail := &model.DNSZoneDetail{
		DNSZoneSummary: buildZoneSummary(decl),
		Records:        []model.DNSRecord{},
	}
	if decl.File == "" {
		return detail, nil
	}
	data, err := os.ReadFile(decl.File)
	if err != nil {
		if os.IsNotExist(err) {
			detail.ParseError = fmt.Sprintf("zone file %s does not exist", decl.File)
			return detail, nil
		}
		return nil, fmt.Errorf("read zone file: %w", err)
	}
	detail.RawContent = string(data)

	pz, err := ParseZoneFile(decl.Name, detail.RawContent)
	if err != nil {
		detail.ParseError = err.Error()
		return detail, nil
	}
	detail.DefaultTTL = pz.DefaultTTL
	detail.SOA = pz.SOA
	detail.Records = pz.Records
	detail.RecordCount = len(pz.Records)
	return detail, nil
}

// CreateZone creates a new primary BIND9 zone file, registers it in named.conf.local, validates, and reloads.
func (m *Manager) CreateZone(ctx context.Context, cfg model.DNSConfig, req model.CreateDNSZoneRequest) (*model.DNSZoneDetail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	zoneName, err := ValidateZoneName(req.Name)
	if err != nil {
		return nil, err
	}

	existing, err := ParseNamedConf(cfg.NamedConfPath)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read %s: %w", cfg.NamedConfPath, err)
	}
	for _, z := range existing {
		if strings.EqualFold(z.Name, zoneName) {
			return nil, ErrZoneExists
		}
	}

	// Determine zone file path safely inside ZonesDir.
	zoneFile := strings.TrimSpace(req.File)
	if zoneFile == "" {
		zoneFile = filepath.Join(cfg.ZonesDir, "db."+zoneName)
	} else {
		if !filepath.IsAbs(zoneFile) {
			zoneFile = filepath.Join(cfg.ZonesDir, filepath.Base(zoneFile))
		}
		zoneFile = filepath.Clean(zoneFile)
		if !isPathWithinDir(zoneFile, cfg.ZonesDir) {
			return nil, fmt.Errorf("zone file path must reside within %s", cfg.ZonesDir)
		}
	}

	if err := os.MkdirAll(filepath.Dir(zoneFile), 0o775); err != nil {
		return nil, fmt.Errorf("create zones directory: %w", err)
	}

	ttl := req.DefaultTTL
	if ttl <= 0 {
		ttl = cfg.DefaultTTL
	}
	if ttl < 30 || ttl > 604800 {
		return nil, errors.New("default_ttl must be between 30 and 604800 seconds")
	}

	primaryNS := strings.TrimSpace(req.PrimaryNS)
	if primaryNS == "" {
		primaryNS = cfg.DefaultPrimaryNS
	}
	if !strings.HasSuffix(primaryNS, ".") {
		primaryNS += "."
	}
	if !validHostnameRe.MatchString(primaryNS) {
		return nil, fmt.Errorf("invalid primary_ns %q", primaryNS)
	}

	adminEmail := normalizeRName(req.AdminEmail)
	if adminEmail == "" {
		adminEmail = cfg.DefaultAdminEmail
	}
	if adminEmail == "" {
		adminEmail = "hostmaster." + zoneName + "."
	}

	refresh := req.Refresh
	if refresh == 0 {
		refresh = 3600
	}
	retry := req.Retry
	if retry == 0 {
		retry = 900
	}
	expire := req.Expire
	if expire == 0 {
		expire = 1209600
	}
	minimum := req.Minimum
	if minimum == 0 {
		minimum = 300
	}

	records := []model.DNSRecord{
		{
			Name:  "@",
			Class: "IN",
			Type:  "NS",
			Value: primaryNS,
		},
	}

	// If PrimaryNSIP is supplied and PrimaryNS is inside this zone, add the glue A/AAAA record.
	if nsIP := strings.TrimSpace(req.PrimaryNSIP); nsIP != "" {
		ip := net.ParseIP(nsIP)
		if ip == nil {
			return nil, fmt.Errorf("invalid primary_ns_ip %q", nsIP)
		}
		nsHostNoDot := strings.ToLower(strings.TrimSuffix(primaryNS, "."))
		suffix := "." + zoneName
		owner := ""
		if strings.HasSuffix(nsHostNoDot, suffix) {
			owner = strings.TrimSuffix(nsHostNoDot, suffix)
		} else if nsHostNoDot == zoneName {
			owner = "@"
		}
		if owner != "" {
			rrType := "AAAA"
			val := ip.String()
			if v4 := ip.To4(); v4 != nil {
				rrType = "A"
				val = v4.String()
			}
			records = append(records, model.DNSRecord{
				Name:    owner,
				Class:   "IN",
				Type:    rrType,
				Value:   val,
				Comment: "Primary nameserver glue",
			})
		}
	}

	pz := &ParsedZone{
		Origin:     zoneName + ".",
		DefaultTTL: ttl,
		SOA: &model.DNSSOA{
			PrimaryNS:  primaryNS,
			AdminEmail: adminEmail,
			Serial:     BumpSerial(0, time.Now()),
			Refresh:    refresh,
			Retry:      retry,
			Expire:     expire,
			Minimum:    minimum,
		},
		Records: records,
	}
	rendered := RenderZoneFile(zoneName, pz)

	// Validate zone file syntax before writing permanently.
	if err := validateZoneContent(ctx, cfg, zoneName, rendered); err != nil {
		return nil, err
	}

	if err := writeFileSafe(zoneFile, []byte(rendered), 0o664); err != nil {
		return nil, fmt.Errorf("write zone file %s: %w", zoneFile, err)
	}

	// Update named.conf.local with rollback on failure.
	origConfBytes, origErr := os.ReadFile(cfg.NamedConfPath)
	origExisted := origErr == nil
	if origErr != nil && !os.IsNotExist(origErr) {
		_ = os.Remove(zoneFile)
		return nil, fmt.Errorf("read %s: %w", cfg.NamedConfPath, origErr)
	}

	allowTransfer := strings.TrimSpace(req.AllowTransfer)
	if allowTransfer == "" {
		allowTransfer = cfg.DefaultAllowTransfer
	}
	newConf := AppendZoneBlock(string(origConfBytes), RenderZoneBlock(zoneName, zoneFile, allowTransfer))
	if err := writeFileSafe(cfg.NamedConfPath, []byte(newConf), 0o664); err != nil {
		_ = os.Remove(zoneFile)
		return nil, fmt.Errorf("update %s: %w", cfg.NamedConfPath, err)
	}

	if err := validateNamedConf(ctx, cfg); err != nil {
		// Rollback config and zone file
		if origExisted {
			_ = writeFileSafe(cfg.NamedConfPath, origConfBytes, 0o664)
		} else {
			_ = os.Remove(cfg.NamedConfPath)
		}
		_ = os.Remove(zoneFile)
		return nil, err
	}

	if err := m.runRNDC(ctx, cfg, "reconfig"); err != nil {
		if origExisted {
			_ = writeFileSafe(cfg.NamedConfPath, origConfBytes, 0o664)
		} else {
			_ = os.Remove(cfg.NamedConfPath)
		}
		_ = os.Remove(zoneFile)
		return nil, fmt.Errorf("rndc reconfig failed (changes rolled back): %w", err)
	}

	return m.GetZone(cfg, zoneName)
}

// UpdateZone updates a zone's SOA parameters or default TTL, increments serial, validates, and reloads.
func (m *Manager) UpdateZone(ctx context.Context, cfg model.DNSConfig, zoneName string, req model.UpdateDNSZoneRequest) (*model.DNSZoneDetail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	clean, err := ValidateZoneName(zoneName)
	if err != nil {
		return nil, err
	}
	decl, pz, origBytes, err := loadEditableZone(cfg.NamedConfPath, clean)
	if err != nil {
		return nil, err
	}

	if req.DefaultTTL != nil {
		if *req.DefaultTTL < 30 || *req.DefaultTTL > 604800 {
			return nil, errors.New("default_ttl must be between 30 and 604800 seconds")
		}
		pz.DefaultTTL = *req.DefaultTTL
	}
	if req.SOA != nil {
		if pz.SOA == nil {
			pz.SOA = &model.DNSSOA{}
		}
		if ns := strings.TrimSpace(req.SOA.PrimaryNS); ns != "" {
			if !strings.HasSuffix(ns, ".") {
				ns += "."
			}
			if !validHostnameRe.MatchString(ns) {
				return nil, fmt.Errorf("invalid primary_ns %q", ns)
			}
			pz.SOA.PrimaryNS = ns
		}
		if em := normalizeRName(req.SOA.AdminEmail); em != "" {
			pz.SOA.AdminEmail = em
		}
		if req.SOA.Refresh > 0 {
			pz.SOA.Refresh = req.SOA.Refresh
		}
		if req.SOA.Retry > 0 {
			pz.SOA.Retry = req.SOA.Retry
		}
		if req.SOA.Expire > 0 {
			pz.SOA.Expire = req.SOA.Expire
		}
		if req.SOA.Minimum > 0 {
			pz.SOA.Minimum = req.SOA.Minimum
		}
	}
	if pz.SOA != nil {
		pz.SOA.Serial = BumpSerial(pz.SOA.Serial, time.Now())
	}

	rendered := RenderZoneFile(decl.Name, pz)
	if err := m.commitZoneFile(ctx, cfg, decl, origBytes, rendered); err != nil {
		return nil, err
	}
	return m.GetZone(cfg, decl.Name)
}

// SaveRawZone validates and saves raw BIND9 zone file content directly.
func (m *Manager) SaveRawZone(ctx context.Context, cfg model.DNSConfig, zoneName, rawContent string, autoBumpSerial bool) (*model.DNSZoneDetail, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	clean, err := ValidateZoneName(zoneName)
	if err != nil {
		return nil, err
	}
	decl, err := findZoneDecl(cfg.NamedConfPath, clean)
	if err != nil {
		return nil, err
	}
	if !isZoneEditable(decl) {
		return nil, ErrZoneReadOnly
	}
	origBytes, err := os.ReadFile(decl.File)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read zone file: %w", err)
	}

	content := strings.ReplaceAll(rawContent, "\r\n", "\n")
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	if autoBumpSerial {
		if bumped, _, ok := BumpRawZoneSerial(content, time.Now()); ok {
			content = bumped
		}
	}

	// Ensure our parser can also understand the zone file cleanly.
	if _, err := ParseZoneFile(decl.Name, content); err != nil {
		return nil, fmt.Errorf("zone syntax error: %w", err)
	}

	if err := m.commitZoneFile(ctx, cfg, decl, origBytes, content); err != nil {
		return nil, err
	}
	return m.GetZone(cfg, decl.Name)
}

// DeleteZone removes a zone block from its BIND config file, validates, reloads, and optionally deletes the zone file.
func (m *Manager) DeleteZone(ctx context.Context, cfg model.DNSConfig, zoneName string, deleteFile bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	clean, err := ValidateZoneName(zoneName)
	if err != nil {
		return err
	}
	decl, err := findZoneDecl(cfg.NamedConfPath, clean)
	if err != nil {
		return err
	}

	origConfBytes, err := os.ReadFile(decl.ConfigFile)
	if err != nil {
		return fmt.Errorf("read %s: %w", decl.ConfigFile, err)
	}

	updatedConf := RemoveZoneSpan(string(origConfBytes), decl.StartOffset, decl.EndOffset)
	if err := writeFileSafe(decl.ConfigFile, []byte(updatedConf), 0o664); err != nil {
		return fmt.Errorf("update %s: %w", decl.ConfigFile, err)
	}

	if err := validateNamedConf(ctx, cfg); err != nil {
		_ = writeFileSafe(decl.ConfigFile, origConfBytes, 0o664)
		return err
	}

	if err := m.runRNDC(ctx, cfg, "reconfig"); err != nil {
		_ = writeFileSafe(decl.ConfigFile, origConfBytes, 0o664)
		return fmt.Errorf("rndc reconfig failed (changes rolled back): %w", err)
	}

	if deleteFile && decl.File != "" {
		_ = os.Remove(decl.File)
		_ = os.Remove(decl.File + ".jnl")
	}
	return nil
}

// AddRecord appends a validated DNS record to a zone, bumps SOA serial, validates, and reloads BIND9.
func (m *Manager) AddRecord(ctx context.Context, cfg model.DNSConfig, zoneName string, in model.DNSRecordInput) (*model.DNSZoneDetail, *model.DNSRecord, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	clean, err := ValidateZoneName(zoneName)
	if err != nil {
		return nil, nil, "", err
	}
	decl, pz, origBytes, err := loadEditableZone(cfg.NamedConfPath, clean)
	if err != nil {
		return nil, nil, "", err
	}

	rec, err := ValidateRecordInput(decl.Name, in)
	if err != nil {
		return nil, nil, "", err
	}
	if err := checkRecordConflicts(pz.Records, rec, -1); err != nil {
		return nil, nil, "", err
	}

	pz.Records = append(pz.Records, rec)
	AssignRecordIDs(pz.Records)
	created := pz.Records[len(pz.Records)-1]

	if pz.SOA != nil {
		pz.SOA.Serial = BumpSerial(pz.SOA.Serial, time.Now())
	}

	rendered := RenderZoneFile(decl.Name, pz)
	if err := m.commitZoneFile(ctx, cfg, decl, origBytes, rendered); err != nil {
		return nil, nil, "", err
	}

	// Best-effort automatic PTR record creation when requested for an IPv4 A record.
	var ptrNote string
	if in.CreatePTR && rec.Type == "A" {
		ptrNote = m.tryCreateMatchingPTRLocked(ctx, cfg, decl.Name, rec)
	}

	detail, err := m.GetZone(cfg, decl.Name)
	if err != nil {
		return nil, nil, ptrNote, err
	}
	return detail, &created, ptrNote, nil
}

// UpdateRecord replaces an existing DNS record identified by recordID, bumps serial, validates, and reloads.
func (m *Manager) UpdateRecord(ctx context.Context, cfg model.DNSConfig, zoneName, recordID string, in model.DNSRecordInput) (*model.DNSZoneDetail, *model.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	clean, err := ValidateZoneName(zoneName)
	if err != nil {
		return nil, nil, err
	}
	decl, pz, origBytes, err := loadEditableZone(cfg.NamedConfPath, clean)
	if err != nil {
		return nil, nil, err
	}

	targetIdx := -1
	for i, r := range pz.Records {
		if r.ID == recordID {
			targetIdx = i
			break
		}
	}
	if targetIdx == -1 {
		return nil, nil, ErrRecordNotFound
	}

	rec, err := ValidateRecordInput(decl.Name, in)
	if err != nil {
		return nil, nil, err
	}
	if err := checkRecordConflicts(pz.Records, rec, targetIdx); err != nil {
		return nil, nil, err
	}

	pz.Records[targetIdx] = rec
	AssignRecordIDs(pz.Records)
	updated := pz.Records[targetIdx]

	if pz.SOA != nil {
		pz.SOA.Serial = BumpSerial(pz.SOA.Serial, time.Now())
	}

	rendered := RenderZoneFile(decl.Name, pz)
	if err := m.commitZoneFile(ctx, cfg, decl, origBytes, rendered); err != nil {
		return nil, nil, err
	}

	detail, err := m.GetZone(cfg, decl.Name)
	if err != nil {
		return nil, nil, err
	}
	return detail, &updated, nil
}

// DeleteRecord removes a DNS record by ID, bumps serial, validates, and reloads.
func (m *Manager) DeleteRecord(ctx context.Context, cfg model.DNSConfig, zoneName, recordID string) (*model.DNSZoneDetail, *model.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	clean, err := ValidateZoneName(zoneName)
	if err != nil {
		return nil, nil, err
	}
	decl, pz, origBytes, err := loadEditableZone(cfg.NamedConfPath, clean)
	if err != nil {
		return nil, nil, err
	}

	targetIdx := -1
	for i, r := range pz.Records {
		if r.ID == recordID {
			targetIdx = i
			break
		}
	}
	if targetIdx == -1 {
		return nil, nil, ErrRecordNotFound
	}

	removed := pz.Records[targetIdx]
	pz.Records = slices.Delete(pz.Records, targetIdx, targetIdx+1)
	AssignRecordIDs(pz.Records)

	if pz.SOA != nil {
		pz.SOA.Serial = BumpSerial(pz.SOA.Serial, time.Now())
	}

	rendered := RenderZoneFile(decl.Name, pz)
	if err := m.commitZoneFile(ctx, cfg, decl, origBytes, rendered); err != nil {
		return nil, nil, err
	}

	detail, err := m.GetZone(cfg, decl.Name)
	if err != nil {
		return nil, nil, err
	}
	return detail, &removed, nil
}

// ReloadAll reloads the BIND9 server configuration and all zones via `rndc reload`.
func (m *Manager) ReloadAll(ctx context.Context, cfg model.DNSConfig) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	if err := validateNamedConf(ctx, cfg); err != nil {
		return "", err
	}
	if cfg.SkipRNDC {
		return "rndc skipped by configuration", nil
	}
	rndcPath, err := resolveBin(cfg.RNDCBin)
	if err != nil {
		return "", fmt.Errorf("%s not found", cfg.RNDCBin)
	}
	out, err := runCommand(ctx, 10*time.Second, rndcPath, "reload")
	if err != nil {
		return out, fmt.Errorf("rndc reload failed: %s", firstNonEmpty(strings.TrimSpace(out), err.Error()))
	}
	return strings.TrimSpace(out), nil
}

// ReloadZone reloads a single zone via `rndc reload <zone>`.
func (m *Manager) ReloadZone(ctx context.Context, cfg model.DNSConfig, zoneName string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	cfg = NormalizeConfig(cfg)
	clean, err := ValidateZoneName(zoneName)
	if err != nil {
		return "", err
	}
	if _, err := findZoneDecl(cfg.NamedConfPath, clean); err != nil {
		return "", err
	}
	if cfg.SkipRNDC {
		return "rndc skipped by configuration", nil
	}
	rndcPath, err := resolveBin(cfg.RNDCBin)
	if err != nil {
		return "", fmt.Errorf("%s not found", cfg.RNDCBin)
	}
	out, err := runCommand(ctx, 10*time.Second, rndcPath, "reload", clean)
	if err != nil {
		return out, fmt.Errorf("rndc reload %s failed: %s", clean, firstNonEmpty(strings.TrimSpace(out), err.Error()))
	}
	return strings.TrimSpace(out), nil
}

// Lookup performs a live DNS query directly against the configured BIND9 server.
func (m *Manager) Lookup(ctx context.Context, cfg model.DNSConfig, req model.DNSLookupRequest) (*model.DNSLookupResponse, error) {
	cfg = NormalizeConfig(cfg)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, errors.New("lookup name is required")
	}
	rrType := strings.ToUpper(strings.TrimSpace(req.Type))
	if rrType == "" {
		rrType = "A"
	}
	serverHost := strings.TrimSpace(req.Server)
	if serverHost == "" {
		serverHost = cfg.ServerHost
	}
	targetAddr := serverHost
	if !strings.Contains(targetAddr, ":") {
		targetAddr = net.JoinHostPort(serverHost, "53")
	}

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, network, targetAddr)
		},
	}

	qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	start := time.Now()
	var answers []string
	var err error

	switch rrType {
	case "A":
		ips, e := resolver.LookupIP(qCtx, "ip4", name)
		err = e
		for _, ip := range ips {
			answers = append(answers, ip.String())
		}
	case "AAAA":
		ips, e := resolver.LookupIP(qCtx, "ip6", name)
		err = e
		for _, ip := range ips {
			answers = append(answers, ip.String())
		}
	case "CNAME":
		cname, e := resolver.LookupCNAME(qCtx, name)
		err = e
		if cname != "" {
			answers = append(answers, cname)
		}
	case "TXT":
		answers, err = resolver.LookupTXT(qCtx, name)
	case "MX":
		mxs, e := resolver.LookupMX(qCtx, name)
		err = e
		for _, mx := range mxs {
			answers = append(answers, fmt.Sprintf("%d %s", mx.Pref, mx.Host))
		}
	case "NS":
		nss, e := resolver.LookupNS(qCtx, name)
		err = e
		for _, ns := range nss {
			answers = append(answers, ns.Host)
		}
	case "PTR":
		answers, err = resolver.LookupAddr(qCtx, name)
	case "SRV":
		_, srvs, e := resolver.LookupSRV(qCtx, "", "", name)
		err = e
		for _, srv := range srvs {
			answers = append(answers, fmt.Sprintf("%d %d %d %s", srv.Priority, srv.Weight, srv.Port, srv.Target))
		}
	default:
		ips, e := resolver.LookupHost(qCtx, name)
		err = e
		answers = ips
	}

	elapsed := time.Since(start).Milliseconds()
	if err != nil {
		return nil, fmt.Errorf("DNS lookup (%s %s @ %s): %w", rrType, name, targetAddr, err)
	}
	if answers == nil {
		answers = []string{}
	}
	return &model.DNSLookupResponse{
		Name:       name,
		Type:       rrType,
		Server:     targetAddr,
		Answers:    answers,
		DurationMs: elapsed,
	}, nil
}

// --- Internal helpers ---

func (m *Manager) tryCreateMatchingPTRLocked(ctx context.Context, cfg model.DNSConfig, fwdZone string, aRec model.DNSRecord) string {
	ip := net.ParseIP(aRec.Value).To4()
	if ip == nil {
		return ""
	}
	revZone := fmt.Sprintf("%d.%d.%d.in-addr.arpa", ip[2], ip[1], ip[0])
	decl, pz, origBytes, err := loadEditableZone(cfg.NamedConfPath, revZone)
	if err != nil {
		return ""
	}
	fqdn := fwdZone + "."
	if aRec.Name != "@" {
		if strings.HasSuffix(aRec.Name, ".") {
			fqdn = aRec.Name
		} else {
			fqdn = aRec.Name + "." + fwdZone + "."
		}
	}
	ptrName := fmt.Sprintf("%d", ip[3])
	// Replace existing PTR for same host octet or append new one.
	ptrRec := model.DNSRecord{
		Name:    ptrName,
		TTL:     aRec.TTL,
		Class:   "IN",
		Type:    "PTR",
		Value:   fqdn,
		Comment: "Auto-PTR from " + fwdZone,
	}
	replaced := false
	for i, existing := range pz.Records {
		if existing.Type == "PTR" && existing.Name == ptrName {
			pz.Records[i] = ptrRec
			replaced = true
			break
		}
	}
	if !replaced {
		pz.Records = append(pz.Records, ptrRec)
	}
	if pz.SOA != nil {
		pz.SOA.Serial = BumpSerial(pz.SOA.Serial, time.Now())
	}
	rendered := RenderZoneFile(decl.Name, pz)
	if err := m.commitZoneFile(ctx, cfg, decl, origBytes, rendered); err != nil {
		return fmt.Sprintf("PTR update in %s failed: %v", revZone, err)
	}
	return fmt.Sprintf("Updated PTR %s.%s -> %s", ptrName, revZone, fqdn)
}

func checkRecordConflicts(records []model.DNSRecord, candidate model.DNSRecord, skipIdx int) error {
	candName := strings.ToLower(candidate.Name)
	for i, r := range records {
		if i == skipIdx {
			continue
		}
		if strings.ToLower(r.Name) != candName {
			continue
		}
		// RFC 1034: CNAME cannot coexist with other record types at the same owner name.
		if candidate.Type == "CNAME" && r.Type != "CNAME" {
			return fmt.Errorf("CNAME for %q conflicts with existing %s record", candidate.Name, r.Type)
		}
		if candidate.Type == "CNAME" && r.Type == "CNAME" {
			return fmt.Errorf("a CNAME record for %q already exists", candidate.Name)
		}
		if r.Type == "CNAME" {
			return fmt.Errorf("cannot add %s record for %q because a CNAME record already exists", candidate.Type, candidate.Name)
		}
		if recordSignature(r) == recordSignature(candidate) {
			return fmt.Errorf("an identical %s record for %q already exists", candidate.Type, candidate.Name)
		}
	}
	return nil
}

func (m *Manager) commitZoneFile(ctx context.Context, cfg model.DNSConfig, decl NamedZoneDecl, origBytes []byte, rendered string) error {
	if err := validateZoneContent(ctx, cfg, decl.Name, rendered); err != nil {
		return err
	}

	// Handle dynamic BIND zones that have an active .jnl journal file.
	hasJournal := false
	if _, err := os.Stat(decl.File + ".jnl"); err == nil && !cfg.SkipRNDC {
		hasJournal = true
		if err := m.runRNDC(ctx, cfg, "freeze", decl.Name); err != nil {
			return fmt.Errorf("rndc freeze %s: %w", decl.Name, err)
		}
		defer func() {
			_ = m.runRNDC(ctx, cfg, "thaw", decl.Name)
		}()
	}

	if err := writeFileSafe(decl.File, []byte(rendered), 0o664); err != nil {
		return fmt.Errorf("write zone file %s: %w", decl.File, err)
	}

	if !hasJournal {
		if err := m.runRNDC(ctx, cfg, "reload", decl.Name); err != nil {
			if origBytes != nil {
				_ = writeFileSafe(decl.File, origBytes, 0o664)
			}
			return fmt.Errorf("rndc reload %s failed (changes rolled back): %w", decl.Name, err)
		}
	}
	return nil
}

func (m *Manager) runRNDC(ctx context.Context, cfg model.DNSConfig, args ...string) error {
	if cfg.SkipRNDC {
		return nil
	}
	rndcPath, err := resolveBin(cfg.RNDCBin)
	if err != nil {
		return fmt.Errorf("%s not found in PATH", cfg.RNDCBin)
	}
	out, err := runCommand(ctx, 10*time.Second, rndcPath, args...)
	if err != nil {
		return errors.New(firstNonEmpty(strings.TrimSpace(out), err.Error()))
	}
	return nil
}

func validateZoneContent(ctx context.Context, cfg model.DNSConfig, zoneName, content string) error {
	binPath, err := resolveBin(cfg.NamedCheckZoneBin)
	if err != nil {
		// If named-checkzone is not installed (e.g. dev workstation), skip external check.
		return nil
	}
	tmp, err := os.CreateTemp("", "truster-checkzone-*.db")
	if err != nil {
		return fmt.Errorf("create checkzone temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.WriteString(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	out, err := runCommand(ctx, 10*time.Second, binPath, zoneName, tmpPath)
	if err != nil {
		return fmt.Errorf("named-checkzone failed: %s", firstNonEmpty(strings.TrimSpace(out), err.Error()))
	}
	return nil
}

func validateNamedConf(ctx context.Context, cfg model.DNSConfig) error {
	binPath, err := resolveBin(cfg.NamedCheckConfBin)
	if err != nil {
		return nil
	}
	// If the main /etc/bind/named.conf exists in the same directory, validate the whole config;
	// otherwise validate the configured file directly.
	target := cfg.NamedConfPath
	mainConf := filepath.Join(filepath.Dir(cfg.NamedConfPath), "named.conf")
	if mainConf != cfg.NamedConfPath {
		if _, err := os.Stat(mainConf); err == nil {
			target = mainConf
		}
	}
	out, err := runCommand(ctx, 10*time.Second, binPath, target)
	if err != nil {
		return fmt.Errorf("named-checkconf failed: %s", firstNonEmpty(strings.TrimSpace(out), err.Error()))
	}
	return nil
}

func resolveBin(bin string) (string, error) {
	if p, err := exec.LookPath(bin); err == nil {
		return p, nil
	}
	if !strings.Contains(bin, "/") {
		for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/bin"} {
			cand := filepath.Join(dir, bin)
			if info, err := os.Stat(cand); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("%s not found", bin)
}

func runCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined
	err := cmd.Run()
	return combined.String(), err
}

func findZoneDecl(confPath, zoneName string) (NamedZoneDecl, error) {
	decls, err := ParseNamedConf(confPath)
	if err != nil {
		if os.IsNotExist(err) {
			return NamedZoneDecl{}, ErrZoneNotFound
		}
		return NamedZoneDecl{}, err
	}
	for _, d := range decls {
		if strings.EqualFold(d.Name, zoneName) {
			return d, nil
		}
	}
	return NamedZoneDecl{}, ErrZoneNotFound
}

func isZoneEditable(decl NamedZoneDecl) bool {
	t := strings.ToLower(decl.Type)
	return (t == "primary" || t == "master") && decl.File != ""
}

func loadEditableZone(confPath, zoneName string) (NamedZoneDecl, *ParsedZone, []byte, error) {
	decl, err := findZoneDecl(confPath, zoneName)
	if err != nil {
		return NamedZoneDecl{}, nil, nil, err
	}
	if !isZoneEditable(decl) {
		return NamedZoneDecl{}, nil, nil, ErrZoneReadOnly
	}
	data, err := os.ReadFile(decl.File)
	if err != nil {
		return NamedZoneDecl{}, nil, nil, fmt.Errorf("read zone file %s: %w", decl.File, err)
	}
	pz, err := ParseZoneFile(decl.Name, string(data))
	if err != nil {
		return NamedZoneDecl{}, nil, nil, fmt.Errorf("parse zone file: %w", err)
	}
	return decl, pz, data, nil
}

func buildZoneSummary(d NamedZoneDecl) model.DNSZoneSummary {
	s := model.DNSZoneSummary{
		Name:          d.Name,
		Type:          d.Type,
		Class:         d.Class,
		File:          d.File,
		ConfigFile:    d.ConfigFile,
		DefaultTTL:    3600,
		Managed:       isZoneEditable(d),
		Reverse:       IsReverseZone(d.Name),
		ConfigOptions: d.ConfigOptions,
	}
	if d.File != "" {
		if info, err := os.Stat(d.File); err == nil && !info.IsDir() {
			mod := info.ModTime().UTC()
			s.ModifiedAt = &mod
			s.Writable = s.Managed && isFileWritable(d.File)
			if data, err := os.ReadFile(d.File); err == nil {
				if pz, err := ParseZoneFile(d.Name, string(data)); err == nil {
					s.DefaultTTL = pz.DefaultTTL
					s.SOA = pz.SOA
					s.RecordCount = len(pz.Records)
				} else {
					s.ParseError = err.Error()
				}
			}
		} else {
			s.ParseError = fmt.Sprintf("zone file %s not found", d.File)
		}
	}
	return s
}

// writeFileSafe writes atomically via temp file + rename when directory is writable,
// falling back to direct truncated write when only the target file is group-writable.
func writeFileSafe(path string, data []byte, defaultMode os.FileMode) error {
	mode := defaultMode
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}

	dir := filepath.Dir(path)
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tmpPath := filepath.Join(dir, ".truster-tmp-"+hex.EncodeToString(rnd[:]))

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
	if err == nil {
		_, wErr := f.Write(data)
		sErr := f.Sync()
		cErr := f.Close()
		if wErr != nil || sErr != nil || cErr != nil {
			_ = os.Remove(tmpPath)
			if wErr != nil {
				return wErr
			}
			if sErr != nil {
				return sErr
			}
			return cErr
		}
		_ = os.Chmod(tmpPath, mode)
		if err := os.Rename(tmpPath, path); err == nil {
			return nil
		}
		_ = os.Remove(tmpPath)
	}

	// Fallback: write directly to existing writable file (e.g. /etc/bind is 0755 root:bind while file is 0664 root:bind).
	f2, err2 := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err2 != nil {
		return err2
	}
	_, wErr := f2.Write(data)
	sErr := f2.Sync()
	cErr := f2.Close()
	if wErr != nil {
		return wErr
	}
	if sErr != nil {
		return sErr
	}
	return cErr
}

func isFileWritable(path string) bool {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func isDirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, ".truster-perm-check-*")
	if err != nil {
		return false
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return true
}

func isPathWithinDir(path, dir string) bool {
	absPath, err1 := filepath.Abs(path)
	absDir, err2 := filepath.Abs(dir)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, absPath)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
