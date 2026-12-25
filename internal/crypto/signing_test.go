package crypto

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"truster/internal/model"
)

func TestManifestSigningAndTamperDetection(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "signing.key")
	signer, err := LoadOrCreateSigner(keyPath)
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}

	// Reload from disk and ensure identical key
	reloaded, err := LoadOrCreateSigner(keyPath)
	if err != nil {
		t.Fatalf("reload signer: %v", err)
	}
	if signer.KeyID != reloaded.KeyID || signer.PublicKeyBase64() != reloaded.PublicKeyBase64() {
		t.Fatalf("reloaded signer does not match original")
	}

	payload := model.ManifestPayload{
		Version:             7,
		EndpointID:          "ep-123",
		IssuedAt:            time.Now().UTC(),
		ExpiresAt:           time.Now().UTC().Add(10 * time.Minute),
		PollIntervalSeconds: 30,
		Certificates: []model.ManifestCert{
			{ID: "c1", Name: "Root CA", SHA256: strings.Repeat("a", 64), SHA1: strings.Repeat("b", 40), IsCA: true, PEM: "PEM1"},
		},
	}

	signed, err := signer.SignManifest(payload)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}

	verified, err := VerifyManifest(signed, signer.PublicKeyBase64())
	if err != nil {
		t.Fatalf("VerifyManifest failed on valid manifest: %v", err)
	}
	if verified.Version != 7 || verified.EndpointID != "ep-123" || len(verified.Certificates) != 1 {
		t.Fatalf("unexpected verified payload: %+v", verified)
	}

	// Tamper with payload bytes -> must fail verification
	tampered := *signed
	tampered.Payload = []byte(strings.Replace(string(signed.Payload), "Root CA", "Evil CA", 1))
	if _, err := VerifyManifest(&tampered, signer.PublicKeyBase64()); err == nil {
		t.Fatalf("expected verification failure for tampered manifest payload")
	}

	// Verify with a different public key -> must fail
	other, err := LoadOrCreateSigner(filepath.Join(t.TempDir(), "other.key"))
	if err != nil {
		t.Fatalf("create other signer: %v", err)
	}
	if _, err := VerifyManifest(signed, other.PublicKeyBase64()); err == nil {
		t.Fatalf("expected verification failure with wrong public key")
	}
}

func TestPasswordHashing(t *testing.T) {
	if _, err := HashPassword("short"); err == nil {
		t.Fatalf("expected short password rejection")
	}
	h, err := HashPassword("super-strong-passphrase!")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword("super-strong-passphrase!", h) {
		t.Fatalf("expected valid password to verify")
	}
	if VerifyPassword("wrong-passphrase", h) {
		t.Fatalf("expected wrong password to fail verification")
	}
}
