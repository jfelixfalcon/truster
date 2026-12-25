//go:build linux || darwin

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
)

// RunPlatformLoop runs the agent reconcile loop with POSIX signal handling.
func RunPlatformLoop(runFn func(ctx context.Context)) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	runFn(ctx)
	return nil
}

// InstallService registers and starts truster-agent under systemd (Linux) or launchd (macOS).
func InstallService(binaryPath, configPath string) error {
	if runtime.GOOS == "darwin" {
		return installLaunchd(binaryPath, configPath)
	}
	return installSystemd(binaryPath, configPath)
}

// UninstallService stops and removes the OS background service.
func UninstallService() error {
	if runtime.GOOS == "darwin" {
		const plist = "/Library/LaunchDaemons/io.truster.agent.plist"
		_, _ = exec.Command("launchctl", "bootout", "system", plist).CombinedOutput()
		_, _ = exec.Command("launchctl", "unload", "-w", plist).CombinedOutput()
		_ = os.Remove(plist)
		return nil
	}
	const unit = "/etc/systemd/system/truster-agent.service"
	_, _ = exec.Command("systemctl", "disable", "--now", "truster-agent").CombinedOutput()
	_ = os.Remove(unit)
	_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
	return nil
}

func installSystemd(binaryPath, configPath string) error {
	unit := fmt.Sprintf(`[Unit]
Description=Truster Certificate Trust Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s run --config %s
Restart=always
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
`, binaryPath, configPath)

	const unitPath = "/etc/systemd/system/truster-agent.service"
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "enable", "--now", "truster-agent").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now truster-agent: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func installLaunchd(binaryPath, configPath string) error {
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>io.truster.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>%s</string>
        <string>run</string>
        <string>--config</string>
        <string>%s</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/truster-agent.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/truster-agent.log</string>
</dict>
</plist>
`, binaryPath, configPath)

	const plistPath = "/Library/LaunchDaemons/io.truster.agent.plist"
	if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
		return fmt.Errorf("write launchd plist: %w", err)
	}
	_, _ = exec.Command("launchctl", "bootout", "system", plistPath).CombinedOutput()
	if out, err := exec.Command("launchctl", "bootstrap", "system", plistPath).CombinedOutput(); err != nil {
		// Fallback for older macOS versions
		if out2, err2 := exec.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); err2 != nil {
			return fmt.Errorf("launchctl load failed: %w (%s / %s)", err2, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
		}
	}
	return nil
}
