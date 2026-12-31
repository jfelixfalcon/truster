package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var allowedAgentBinaries = map[string]bool{
	"truster-agent-linux-amd64":       true,
	"truster-agent-linux-arm64":       true,
	"truster-agent-linux-arm":         true,
	"truster-agent-darwin-arm64":      true,
	"truster-agent-darwin-amd64":      true,
	"truster-agent-windows-amd64.exe": true,
	"truster-agent-windows-arm64.exe": true,
	"truster-android.apk":             true,
}

func (s *Server) listAvailableAgents() []string {
	if s.cfg.AgentsDir == "" {
		return []string{}
	}
	entries, err := os.ReadDir(s.cfg.AgentsDir)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && allowedAgentBinaries[e.Name()] {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) handleDownloadAgent(w http.ResponseWriter, r *http.Request) {
	filename := r.PathValue("filename")
	if !allowedAgentBinaries[filename] {
		writeError(w, http.StatusNotFound, "agent binary not found")
		return
	}
	if s.cfg.AgentsDir == "" {
		writeError(w, http.StatusNotFound, "agent binary directory not configured")
		return
	}

	fullPath := filepath.Join(s.cfg.AgentsDir, filename)
	f, err := os.Open(fullPath)
	if err != nil {
		if strings.HasSuffix(filename, ".apk") {
			writeError(w, http.StatusNotFound, "Android APK is not yet built on the server (run 'make android')")
			return
		}
		writeError(w, http.StatusNotFound, "prebuilt binary for this platform is not yet uploaded on the server (run 'make agents')")
		return
	}
	defer f.Close()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err == nil {
		w.Header().Set("X-Truster-SHA256", hex.EncodeToString(hasher.Sum(nil)))
		_, _ = f.Seek(0, io.SeekStart)
	}
	contentType := "application/octet-stream"
	if strings.HasSuffix(filename, ".apk") {
		contentType = "application/vnd.android.package-archive"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	http.ServeFile(w, r, fullPath)
}

func (s *Server) handleInstallScriptUnix(w http.ResponseWriter, r *http.Request) {
	defaultServer := strings.ReplaceAll(s.effectiveServerURL(r), `"`, "")
	const tmpl = `#!/bin/sh
set -eu

SERVER="__DEFAULT_SERVER__"
TOKEN=""
TLS_PIN=""
NAME=""

while [ $# -gt 0 ]; do
  case "$1" in
    --server) SERVER="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --tls-pin) TLS_PIN="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [ -z "$TOKEN" ]; then
  echo "Error: --token is required" >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: please run as root (e.g., via sudo)" >&2
  exit 1
fi

OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"

case "$OS_RAW" in
  Linux) OS="linux" ;;
  Darwin) OS="darwin" ;;
  *) echo "Unsupported OS: $OS_RAW" >&2; exit 1 ;;
esac

case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  armv7l|armv6l|arm) ARCH="arm" ;;
  *) echo "Unsupported architecture: $ARCH_RAW" >&2; exit 1 ;;
esac

BIN_NAME="truster-agent-${OS}-${ARCH}"
DOWNLOAD_URL="${SERVER%/}/downloads/${BIN_NAME}"
DEST="/usr/local/bin/truster-agent"
TMP_BIN="$(mktemp)"

CURL_FLAGS="-fsSL"
if [ -n "$TLS_PIN" ]; then
  CURL_FLAGS="-fsSLk"
fi

echo "==> Downloading ${BIN_NAME} from ${SERVER}..."
curl $CURL_FLAGS "$DOWNLOAD_URL" -o "$TMP_BIN"
chmod 0755 "$TMP_BIN"
mkdir -p /usr/local/bin
mv "$TMP_BIN" "$DEST"

echo "==> Enrolling endpoint with Truster..."
if [ -n "$NAME" ]; then
  "$DEST" enroll --server "$SERVER" --token "$TOKEN" ${TLS_PIN:+--tls-pin "$TLS_PIN"} --name "$NAME"
else
  "$DEST" enroll --server "$SERVER" --token "$TOKEN" ${TLS_PIN:+--tls-pin "$TLS_PIN"}
fi

echo "==> Running initial certificate sync..."
"$DEST" run --once

echo "==> Installing background service..."
"$DEST" install-service

echo "==> Truster agent installed and running!"
`
	script := strings.ReplaceAll(tmpl, "__DEFAULT_SERVER__", defaultServer)
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_, _ = w.Write([]byte(script))
}

func (s *Server) handleInstallScriptWindows(w http.ResponseWriter, r *http.Request) {
	defaultServer := strings.ReplaceAll(s.effectiveServerURL(r), `"`, "")
	const tmpl = `function Install-TrusterAgent {
    param(
        [string]$Server = "__DEFAULT_SERVER__",
        [Parameter(Mandatory=$true)][string]$Token,
        [string]$TlsPin = "",
        [string]$Name = ""
    )

    $ErrorActionPreference = "Stop"

    $currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Please run PowerShell as Administrator."
    }

    $arch = "amd64"
    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        $arch = "arm64"
    }

    $binName = "truster-agent-windows-$arch.exe"
    $url = "$($Server.TrimEnd('/'))/downloads/$binName"
    $installDir = "C:\Program Files\Truster"
    $dest = Join-Path $installDir "truster-agent.exe"

    New-Item -ItemType Directory -Force -Path $installDir | Out-Null

    if ($TlsPin -ne "") {
        [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    Write-Host "==> Downloading $binName from $Server..."
    (New-Object Net.WebClient).DownloadFile($url, $dest)

    $enrollArgs = @("enroll", "--server", $Server, "--token", $Token)
    if ($TlsPin -ne "") { $enrollArgs += @("--tls-pin", $TlsPin) }
    if ($Name -ne "") { $enrollArgs += @("--name", $Name) }

    Write-Host "==> Enrolling endpoint with Truster..."
    & $dest @enrollArgs
    if ($LASTEXITCODE -ne 0) { throw "Enrollment failed with exit code $LASTEXITCODE" }

    Write-Host "==> Running initial certificate sync..."
    & $dest run --once

    Write-Host "==> Installing Windows service..."
    & $dest install-service
    if ($LASTEXITCODE -ne 0) { throw "Service installation failed with exit code $LASTEXITCODE" }

    Write-Host "==> Truster agent installed and running!"
}
`
	script := strings.ReplaceAll(tmpl, "__DEFAULT_SERVER__", defaultServer)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(script))
}
