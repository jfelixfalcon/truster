package dnsbind

import (
	"errors"
	"path/filepath"
	"strings"

	"truster/internal/model"
)

// DefaultConfig returns sensible Debian/Ubuntu BIND9 defaults for the co-located server.
func DefaultConfig() model.DNSConfig {
	return model.DNSConfig{
		Enabled:              true,
		ServerHost:           "192.168.50.162",
		NamedConfPath:        "/etc/bind/named.conf.local",
		ZonesDir:             "/etc/bind/zones",
		RNDCBin:              "rndc",
		NamedCheckZoneBin:    "named-checkzone",
		NamedCheckConfBin:    "named-checkconf",
		DefaultTTL:           3600,
		DefaultPrimaryNS:     "ns1.emicolabs.com.",
		DefaultAdminEmail:    "hostmaster.emicolabs.com.",
		DefaultAllowTransfer: "none",
		SkipRNDC:             false,
	}
}

// NormalizeConfig fills blank values with defaults and cleans paths.
func NormalizeConfig(cfg model.DNSConfig) model.DNSConfig {
	def := DefaultConfig()
	cfg.ServerHost = strings.TrimSpace(cfg.ServerHost)
	if cfg.ServerHost == "" {
		cfg.ServerHost = def.ServerHost
	}
	cfg.NamedConfPath = strings.TrimSpace(cfg.NamedConfPath)
	if cfg.NamedConfPath == "" {
		cfg.NamedConfPath = def.NamedConfPath
	} else {
		cfg.NamedConfPath = filepath.Clean(cfg.NamedConfPath)
	}
	cfg.ZonesDir = strings.TrimSpace(cfg.ZonesDir)
	if cfg.ZonesDir == "" {
		cfg.ZonesDir = def.ZonesDir
	} else {
		cfg.ZonesDir = filepath.Clean(cfg.ZonesDir)
	}
	cfg.RNDCBin = strings.TrimSpace(cfg.RNDCBin)
	if cfg.RNDCBin == "" {
		cfg.RNDCBin = def.RNDCBin
	}
	cfg.NamedCheckZoneBin = strings.TrimSpace(cfg.NamedCheckZoneBin)
	if cfg.NamedCheckZoneBin == "" {
		cfg.NamedCheckZoneBin = def.NamedCheckZoneBin
	}
	cfg.NamedCheckConfBin = strings.TrimSpace(cfg.NamedCheckConfBin)
	if cfg.NamedCheckConfBin == "" {
		cfg.NamedCheckConfBin = def.NamedCheckConfBin
	}
	if cfg.DefaultTTL <= 0 {
		cfg.DefaultTTL = def.DefaultTTL
	}
	cfg.DefaultPrimaryNS = strings.TrimSpace(cfg.DefaultPrimaryNS)
	if cfg.DefaultPrimaryNS == "" {
		cfg.DefaultPrimaryNS = def.DefaultPrimaryNS
	}
	cfg.DefaultAdminEmail = normalizeRName(strings.TrimSpace(cfg.DefaultAdminEmail))
	if cfg.DefaultAdminEmail == "" {
		cfg.DefaultAdminEmail = def.DefaultAdminEmail
	}
	cfg.DefaultAllowTransfer = strings.TrimSpace(cfg.DefaultAllowTransfer)
	if cfg.DefaultAllowTransfer == "" {
		cfg.DefaultAllowTransfer = def.DefaultAllowTransfer
	}
	return cfg
}

// ValidateConfig checks BIND9 configuration for safety and sanity.
func ValidateConfig(cfg model.DNSConfig) error {
	if !filepath.IsAbs(cfg.NamedConfPath) {
		return errors.New("named_conf_path must be an absolute path")
	}
	if !filepath.IsAbs(cfg.ZonesDir) {
		return errors.New("zones_dir must be an absolute path")
	}
	if cfg.DefaultTTL < 30 || cfg.DefaultTTL > 604800 {
		return errors.New("default_ttl must be between 30 and 604800 seconds")
	}
	if strings.ContainsAny(cfg.RNDCBin, ";|&$`\n\r") {
		return errors.New("invalid rndc_bin value")
	}
	if strings.ContainsAny(cfg.NamedCheckZoneBin, ";|&$`\n\r") {
		return errors.New("invalid named_checkzone_bin value")
	}
	if strings.ContainsAny(cfg.NamedCheckConfBin, ";|&$`\n\r") {
		return errors.New("invalid named_checkconf_bin value")
	}
	if strings.ContainsAny(cfg.DefaultAllowTransfer, "{}\n\r") {
		return errors.New("invalid default_allow_transfer value")
	}
	return nil
}

// normalizeRName converts admin@example.com into BIND SOA format admin.example.com.
func normalizeRName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "@") {
		parts := strings.SplitN(raw, "@", 2)
		local := strings.ReplaceAll(parts[0], ".", `\.`)
		domain := strings.TrimRight(parts[1], ".")
		if domain != "" {
			return local + "." + domain + "."
		}
	}
	if !strings.HasSuffix(raw, ".") {
		raw += "."
	}
	return raw
}
