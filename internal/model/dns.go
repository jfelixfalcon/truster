package model

import "time"

// DNSConfig holds local BIND9 integration settings persisted in SQLite.
type DNSConfig struct {
	Enabled              bool   `json:"enabled"`
	ServerHost           string `json:"server_host"`
	NamedConfPath        string `json:"named_conf_path"`
	ZonesDir             string `json:"zones_dir"`
	RNDCBin              string `json:"rndc_bin"`
	NamedCheckZoneBin    string `json:"named_checkzone_bin"`
	NamedCheckConfBin    string `json:"named_checkconf_bin"`
	DefaultTTL           int    `json:"default_ttl"`
	DefaultPrimaryNS     string `json:"default_primary_ns"`
	DefaultAdminEmail    string `json:"default_admin_email"`
	DefaultAllowTransfer string `json:"default_allow_transfer"`
	SkipRNDC             bool   `json:"skip_rndc"`
}

// DNSStatus reports live BIND9 health, file permissions, and binary availability.
type DNSStatus struct {
	Enabled            bool     `json:"enabled"`
	ServerHost         string   `json:"server_host"`
	NamedConfPath      string   `json:"named_conf_path"`
	ZonesDir           string   `json:"zones_dir"`
	NamedConfExists    bool     `json:"named_conf_exists"`
	NamedConfWritable  bool     `json:"named_conf_writable"`
	ZonesDirExists     bool     `json:"zones_dir_exists"`
	ZonesDirWritable   bool     `json:"zones_dir_writable"`
	RNDCAvailable      bool     `json:"rndc_available"`
	CheckZoneAvailable bool     `json:"checkzone_available"`
	CheckConfAvailable bool     `json:"checkconf_available"`
	BindHealthy        bool     `json:"bind_healthy"`
	RNDCStatus         string   `json:"rndc_status"`
	ZoneCount          int      `json:"zone_count"`
	Warnings           []string `json:"warnings"`
}

// DNSSOA captures Start of Authority metadata for a BIND9 zone.
type DNSSOA struct {
	PrimaryNS  string `json:"primary_ns"`
	AdminEmail string `json:"admin_email"`
	Serial     uint32 `json:"serial"`
	Refresh    uint32 `json:"refresh"`
	Retry      uint32 `json:"retry"`
	Expire     uint32 `json:"expire"`
	Minimum    uint32 `json:"minimum"`
}

// DNSRecord represents a single resource record inside a zone file.
type DNSRecord struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	TTL      int    `json:"ttl"`
	Class    string `json:"class"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Priority *int   `json:"priority,omitempty"`
	Weight   *int   `json:"weight,omitempty"`
	Port     *int   `json:"port,omitempty"`
	Flags    *int   `json:"flags,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// DNSZoneSummary summarizes a zone declared in BIND9 configuration.
type DNSZoneSummary struct {
	Name          string     `json:"name"`
	Type          string     `json:"type"`
	Class         string     `json:"class"`
	File          string     `json:"file"`
	ConfigFile    string     `json:"config_file"`
	DefaultTTL    int        `json:"default_ttl"`
	SOA           *DNSSOA    `json:"soa,omitempty"`
	RecordCount   int        `json:"record_count"`
	Managed       bool       `json:"managed"`
	Writable      bool       `json:"writable"`
	Reverse       bool       `json:"reverse"`
	ConfigOptions string     `json:"config_options,omitempty"`
	ParseError    string     `json:"parse_error,omitempty"`
	ModifiedAt    *time.Time `json:"modified_at,omitempty"`
}

// DNSZoneDetail includes full structured records and raw zone file content.
type DNSZoneDetail struct {
	DNSZoneSummary
	Records    []DNSRecord `json:"records"`
	RawContent string      `json:"raw_content"`
}

// CreateDNSZoneRequest defines parameters to provision a new BIND9 primary zone.
type CreateDNSZoneRequest struct {
	Name          string `json:"name"`
	File          string `json:"file,omitempty"`
	PrimaryNS     string `json:"primary_ns"`
	PrimaryNSIP   string `json:"primary_ns_ip,omitempty"`
	AdminEmail    string `json:"admin_email"`
	DefaultTTL    int    `json:"default_ttl"`
	Refresh       uint32 `json:"refresh,omitempty"`
	Retry         uint32 `json:"retry,omitempty"`
	Expire        uint32 `json:"expire,omitempty"`
	Minimum       uint32 `json:"minimum,omitempty"`
	AllowTransfer string `json:"allow_transfer,omitempty"`
}

// UpdateDNSZoneRequest modifies a zone's SOA or default TTL.
type UpdateDNSZoneRequest struct {
	DefaultTTL *int    `json:"default_ttl,omitempty"`
	SOA        *DNSSOA `json:"soa,omitempty"`
}

// DNSRecordInput defines fields for creating or updating a DNS record.
type DNSRecordInput struct {
	Name      string `json:"name"`
	TTL       int    `json:"ttl"`
	Type      string `json:"type"`
	Value     string `json:"value"`
	Priority  *int   `json:"priority,omitempty"`
	Weight    *int   `json:"weight,omitempty"`
	Port      *int   `json:"port,omitempty"`
	Flags     *int   `json:"flags,omitempty"`
	Tag       string `json:"tag,omitempty"`
	Comment   string `json:"comment,omitempty"`
	CreatePTR bool   `json:"create_ptr,omitempty"`
}

// DNSLookupRequest asks the server to query BIND9 directly for verification.
type DNSLookupRequest struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Server string `json:"server,omitempty"`
}

// DNSLookupResponse returns live DNS resolution results.
type DNSLookupResponse struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Server     string   `json:"server"`
	Answers    []string `json:"answers"`
	DurationMs int64    `json:"duration_ms"`
}
