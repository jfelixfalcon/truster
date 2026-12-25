package agent

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Config holds persisted agent enrollment credentials and server pin settings.
type Config struct {
	ServerURL           string `json:"server_url"`
	EndpointID          string `json:"endpoint_id"`
	EndpointName        string `json:"endpoint_name"`
	DeviceToken         string `json:"device_token"`
	ManifestPublicKey   string `json:"manifest_public_key"`
	ManifestKeyID       string `json:"manifest_key_id"`
	TLSPin              string `json:"tls_pin,omitempty"`
	PollIntervalSeconds int    `json:"poll_interval_seconds"`
	StateDir            string `json:"state_dir,omitempty"`
}

// DefaultConfigPath returns the platform-standard path for agent config.json.
func DefaultConfigPath() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "Truster", "config.json")
	case "darwin":
		return "/Library/Application Support/Truster/config.json"
	default:
		return "/etc/truster/config.json"
	}
}

// DefaultStateDir returns the platform-standard directory for agent state and staged certs.
func DefaultStateDir() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(os.Getenv("ProgramData"), "Truster")
	case "darwin":
		return "/Library/Application Support/Truster"
	default:
		return "/var/lib/truster"
	}
}

// LoadConfig reads and decodes the agent configuration from path.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.PollIntervalSeconds < 5 {
		cfg.PollIntervalSeconds = 30
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir()
	}
	return &cfg, nil
}

// SaveConfig persists agent configuration with restrictive 0600 permissions.
func SaveConfig(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir config dir: %w", err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}

// HostInfo describes the local machine for heartbeats and enrollment.
type HostInfo struct {
	Hostname  string
	OS        string
	Arch      string
	Distro    string
	IPAddress string
}

// DetectHostInfo gathers basic system metadata.
func DetectHostInfo() HostInfo {
	hn, _ := os.Hostname()
	return HostInfo{
		Hostname:  hn,
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
		Distro:    detectDistro(),
		IPAddress: detectPrimaryIP(),
	}
}

func detectDistro() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	case "linux":
		raw, err := os.ReadFile("/etc/os-release")
		if err != nil {
			return "linux"
		}
		var pretty, id string
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				pretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
			} else if strings.HasPrefix(line, "ID=") {
				id = strings.Trim(strings.TrimPrefix(line, "ID="), `"`)
			}
		}
		if pretty != "" {
			return pretty
		}
		if id != "" {
			return id
		}
		return "linux"
	default:
		return runtime.GOOS
	}
}

func detectPrimaryIP() string {
	// Prefer the outbound interface address if reachable on the LAN without sending packets.
	if conn, err := net.Dial("udp4", "192.0.2.1:80"); err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil {
			return addr.IP.String()
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				return ip4.String()
			}
		}
	}
	return ""
}
