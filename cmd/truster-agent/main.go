package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"truster/internal/agent"
	"truster/internal/model"
	"truster/internal/telemetry"
)

var Version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	switch cmd {
	case "enroll":
		runEnroll(args)
	case "run":
		runAgent(args)
	case "status":
		runStatus(args)
	case "install-service":
		runInstallService(args)
	case "uninstall-service":
		if err := agent.UninstallService(); err != nil {
			log.Fatalf("uninstall-service failed: %v", err)
		}
		fmt.Println("Truster agent service uninstalled.")
	case "version", "--version", "-v":
		fmt.Printf("truster-agent v%s\n", Version)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", cmd)
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `truster-agent v%s - Lightweight Certificate Trust Pull Agent

Usage:
  truster-agent enroll --server <URL> --token <TOKEN> [--tls-pin <SHA256>] [--name <NAME>] [--config <PATH>]
  truster-agent run [--once] [--config <PATH>]
  truster-agent status [--config <PATH>]
  truster-agent install-service [--config <PATH>]
  truster-agent uninstall-service
  truster-agent version
`, Version)
}

func runEnroll(args []string) {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	serverURL := fs.String("server", "", "Truster server URL (e.g. https://truster.example.com)")
	token := fs.String("token", "", "One-time or reusable enrollment token")
	tlsPin := fs.String("tls-pin", "", "Pinned server TLS SHA-256 certificate fingerprint")
	name := fs.String("name", "", "Optional friendly endpoint name")
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to write agent config.json")
	stateDir := fs.String("state-dir", agent.DefaultStateDir(), "Directory for agent state")
	_ = fs.Parse(args)

	if strings.TrimSpace(*serverURL) == "" || strings.TrimSpace(*token) == "" {
		log.Fatal("--server and --token are required")
	}

	host := agent.DetectHostInfo()
	client := agent.NewClient(*serverURL, "", "", *tlsPin)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	resp, err := client.Enroll(ctx, model.EnrollRequest{
		Token:        strings.TrimSpace(*token),
		Name:         strings.TrimSpace(*name),
		Hostname:     host.Hostname,
		OS:           host.OS,
		Arch:         host.Arch,
		Distro:       host.Distro,
		IPAddress:    host.IPAddress,
		AgentVersion: Version,
	})
	if err != nil {
		log.Fatalf("enrollment failed: %v", err)
	}

	cfg := &agent.Config{
		ServerURL:           strings.TrimRight(strings.TrimSpace(*serverURL), "/"),
		EndpointID:          resp.EndpointID,
		EndpointName:        resp.EndpointName,
		DeviceToken:         resp.DeviceToken,
		ManifestPublicKey:   resp.ManifestPublicKey,
		ManifestKeyID:       resp.ManifestKeyID,
		TLSPin:              strings.ToLower(strings.ReplaceAll(strings.TrimSpace(*tlsPin), ":", "")),
		PollIntervalSeconds: resp.PollIntervalSeconds,
		StateDir:            *stateDir,
	}

	if err := agent.SaveConfig(*cfgPath, cfg); err != nil {
		log.Fatalf("save config: %v", err)
	}

	fmt.Printf("Enrolled endpoint %q (id=%s)\n", cfg.EndpointName, cfg.EndpointID)
	fmt.Printf("Pinned Ed25519 manifest key ID: %s\n", cfg.ManifestKeyID)
	fmt.Printf("Config saved to %s\n", *cfgPath)
}

func runAgent(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent config.json")
	once := fs.Bool("once", false, "Run a single reconcile cycle and exit")
	otelEndpoint := fs.String("otel-endpoint", "", "Optional OpenTelemetry OTLP/HTTP endpoint (or set OTEL_EXPORTER_OTLP_ENDPOINT)")
	otelInsecure := fs.Bool("otel-insecure", false, "Use plain HTTP for OTLP endpoint")
	_ = fs.Parse(args)

	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	tel, err := telemetry.Init(context.Background(), telemetry.Config{
		ServiceName: "truster-agent",
		Version:     Version,
		Endpoint:    *otelEndpoint,
		Insecure:    *otelInsecure,
	})
	if err != nil {
		log.Printf("warning: failed to init OpenTelemetry: %v", err)
	} else {
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = tel.Shutdown(ctx)
		}()
	}

	ts, err := agent.NewPlatformTrustStore(cfg.StateDir)
	if err != nil {
		log.Fatalf("init trust store: %v", err)
	}

	client := agent.NewClient(cfg.ServerURL, cfg.EndpointID, cfg.DeviceToken, cfg.TLSPin)
	rec := agent.NewReconciler(cfg, client, ts, Version)

	if *once {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if _, err := rec.ReconcileOnce(ctx); err != nil {
			log.Fatalf("sync failed: %v", err)
		}
		log.Printf("Sync completed successfully (%s)", ts.Name())
		return
	}

	log.Printf("truster-agent v%s starting for endpoint %q (store=%s, server=%s)",
		Version, cfg.EndpointName, ts.Name(), cfg.ServerURL)

	err = agent.RunPlatformLoop(func(ctx context.Context) {
		pollSec := cfg.PollIntervalSeconds
		for {
			runCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
			nextPoll, rerr := rec.ReconcileOnce(runCtx)
			cancel()
			if rerr != nil {
				log.Printf("reconcile error: %v", rerr)
			} else if nextPoll >= 5 {
				pollSec = nextPoll
			}

			timer := time.NewTimer(time.Duration(pollSec) * time.Second)
			select {
			case <-ctx.Done():
				timer.Stop()
				log.Println("truster-agent stopping.")
				return
			case <-timer.C:
			}
		}
	})
	if err != nil {
		log.Fatalf("agent loop exited with error: %v", err)
	}
}

func runStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent config.json")
	_ = fs.Parse(args)

	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("not enrolled or unreadable config (%s): %v", *cfgPath, err)
	}
	ts, err := agent.NewPlatformTrustStore(cfg.StateDir)
	if err != nil {
		log.Fatalf("trust store error: %v", err)
	}
	fps, err := ts.ListManaged()
	if err != nil {
		log.Fatalf("list managed certs: %v", err)
	}

	fmt.Printf("Endpoint:      %s (%s)\n", cfg.EndpointName, cfg.EndpointID)
	fmt.Printf("Server:        %s\n", cfg.ServerURL)
	fmt.Printf("Trust Store:   %s\n", ts.Name())
	fmt.Printf("Manifest Key:  %s\n", cfg.ManifestKeyID)
	fmt.Printf("TLS Pin:       %s\n", cfg.TLSPin)
	fmt.Printf("Installed (%d):\n", len(fps))
	for _, fp := range fps {
		fmt.Printf("  - %s\n", fp)
	}
}

func runInstallService(args []string) {
	fs := flag.NewFlagSet("install-service", flag.ExitOnError)
	cfgPath := fs.String("config", agent.DefaultConfigPath(), "Path to agent config.json")
	_ = fs.Parse(args)

	exePath, err := os.Executable()
	if err != nil {
		log.Fatalf("determine executable path: %v", err)
	}
	if err := agent.InstallService(exePath, *cfgPath); err != nil {
		log.Fatalf("install-service failed: %v", err)
	}
	fmt.Println("Truster agent background service installed and started.")
}
