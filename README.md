# Truster

Lightweight, DevSecOps-hardened network certificate trust manager designed for Raspberry Pi (ARM) with cross-platform pull agents for **Linux**, **macOS**, **Windows**, and **Android**.

## Features

- **Server (`truster-server`)**: Single statically compiled Go binary with embedded React + Tailwind Web UI (Light / System / Dark mode) and pure-Go SQLite (`modernc.org/sqlite`, WAL mode). Zero external database or runtime required (~20 MB RAM on Raspberry Pi).
- **Pull Agent (`truster-agent`)**: Lightweight, least-privilege Go daemon running on each endpoint.
  - **No inbound admin ports or SSH keys** stored on the Raspberry Pi.
  - **TLS Certificate Pinning**: Agents verify the exact SHA-256 fingerprint of the Truster server TLS certificate.
  - **Ed25519 Signed Manifests**: Every desired-state certificate manifest is cryptographically signed; agents verify signature, expiration, endpoint binding, and certificate SHA-256 before modifying the OS trust store.
  - **OS-Native Trust Stores & Drift Healing**: Manages namespaced `truster-*` certificates across Linux (`update-ca-certificates`, `update-ca-trust`, `trust`), macOS (`System.keychain`), and Windows (`LocalMachine\Root` + native Windows Service).
  - **Android Native Client (`android/`)**: Kotlin + Jetpack Compose app (Android 8.0–15) with QR / `truster://enroll` onboarding, constant-time TLS SHA-256 pinning, Ed25519 manifest verification, live `AndroidCAStore` compliance inspection, background `WorkManager` sync + drift notifications, and adaptive trust modes (Standard Guided, Device Owner/Work Profile MDM via `DevicePolicyManager`, and Root/Magisk user + Android 14+ Conscrypt APEX system CA sync).
  - **Private Key Guardrail**: Rejects any upload containing private key material both in the UI and server-side.
- **OIDC Single Sign-On (Google Cloud Ready)**: Authorization Code + PKCE (`S256`) + JWKS ID-token verification, AES-256-GCM encrypted client secret storage, and fail-closed Allowed Email / Google Workspace (`hd`) domain allowlists.
- **BIND9 DNS Zones & Records Management**: Manage co-located BIND9 primary forward & reverse zones (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`, `PTR`, `SRV`, `CAA`), SOA settings, and raw zone files directly from the Web UI with `named-checkzone` / `named-checkconf` pre-commit validation, automatic `YYYYMMDDnn` SOA serial increments, rollback on error, `rndc` reloads, and live DNS lookups.
- **OpenTelemetry (OTel) Native**: OTLP/HTTP traces & metrics (`OTEL_EXPORTER_OTLP_ENDPOINT`), W3C `traceparent` propagation from agents to server, and custom fleet compliance gauges (`truster.endpoints.count`, `truster.certificates.count`, `truster.manifest.version`, `truster.agent.*`, `truster.auth.events`).

## Quick Start (Local Development)

```bash
# Build frontend, local server, and all cross-platform agents
make all

# Build and unit-test the Android APK (requires Docker; outputs dist/agents/truster-android.apk)
make android

# Run the server locally
./dist/truster-server --listen :8443 --data-dir ./data --agents-dir ./dist/agents --server-url https://127.0.0.1:8443
```

Open `https://127.0.0.1:8443` and create your administrator account on first launch.

## Google Cloud OIDC Setup

1. In **Google Cloud Console → APIs & Services → Credentials**, create an **OAuth 2.0 Client ID** (Application type: **Web application**).
2. Add your Truster Redirect URI under **Authorized redirect URIs** (note: Google requires a domain name or `localhost`—for a LAN deployment, point a private DNS hostname such as `truster.example.com` to your server's LAN IP):
   ```text
   https://truster.example.com/api/v1/auth/oidc/callback
   ```
3. In Truster **Settings → OIDC Single Sign-On**, click **Use Google Cloud Preset**, paste your **Client ID** and **Client Secret**, add your **Allowed Emails** (e.g. `you@example.com`) or **Allowed Google Workspace Domains**, click **Test** to verify discovery, enable OIDC, and click **Save OIDC Settings**.

You can also bootstrap OIDC via environment variables (`TRUSTER_OIDC_ENABLED=true`, `TRUSTER_OIDC_ISSUER_URL=https://accounts.google.com`, `TRUSTER_OIDC_CLIENT_ID`, `TRUSTER_OIDC_CLIENT_SECRET`, `TRUSTER_OIDC_ALLOWED_EMAILS`, `TRUSTER_OIDC_ALLOWED_DOMAINS`).

## OpenTelemetry (OTel) Configuration

Truster honors standard OpenTelemetry environment variables or CLI flags (`--otel-endpoint`, `--otel-insecure`, `--otel-service-name`). On your Raspberry Pi, create `/etc/truster/server.env`:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://otel-collector.example.com:4318
OTEL_SERVICE_NAME=truster-server
# Optional headers (e.g. Grafana Cloud / Honeycomb / Google Cloud OTel Collector):
# OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer <token>"
```

Then restart the service: `sudo systemctl restart truster.service`.

## BIND9 DNS Zones & Records Management

When Truster runs on the same host as BIND9 (e.g. `192.168.50.162` serving `truster.emicolabs.com`), open the **DNS Zones** tab to create/delete primary zones, add/edit/delete records (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `NS`, `PTR`, `SRV`, `CAA`), edit SOA settings, edit raw zone files with `named-checkzone` validation, and run live DNS lookups.

`deploy/deploy-pi.sh` automatically configures least-privilege BIND9 group permissions (`bind` group + systemd drop-in `/etc/systemd/system/truster.service.d/bind9.conf` + `rndc.key` group read access, preserving `NoNewPrivileges=true`). To apply or re-apply permissions manually on the host:

```bash
sudo /usr/local/share/truster/setup-bind-permissions.sh
```

Custom paths can be configured in **Settings → BIND9 DNS Server Integration** or via environment variables (`TRUSTER_DNS_SERVER_HOST`, `TRUSTER_DNS_NAMED_CONF`, `TRUSTER_DNS_ZONES_DIR`, `TRUSTER_DNS_DEFAULT_NS`, `TRUSTER_DNS_DEFAULT_EMAIL`, `TRUSTER_DNS_DEFAULT_TTL`).

## Deploy to Raspberry Pi

```bash
PI_USER=<your-pi-user> PI_HOST=<your-pi-ip> SERVER_URL=https://truster.example.com SSH_KEY=~/.ssh/id_ed25519 ./deploy/deploy-pi.sh
```

## Running Tests

```bash
make test
```
