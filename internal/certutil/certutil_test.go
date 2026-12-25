package certutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func generateTestCert(t *testing.T, isCA bool) (certPEM []byte, certDER []byte, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject: pkix.Name{
			CommonName:   "Homelab Root CA",
			Organization: []string{"Truster Test"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		DNSNames:              []string{"internal.home.arpa"},
		IPAddresses:           []net.IP{net.ParseIP("192.0.2.10")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kBytes, _ := x509.MarshalECPrivateKey(priv)
	kPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kBytes})
	return cPEM, der, kPEM
}

func TestParseCertificate_PEMAndDER(t *testing.T) {
	certPEM, certDER, _ := generateTestCert(t, true)

	parsedPEM, err := ParseCertificate(certPEM)
	if err != nil {
		t.Fatalf("ParseCertificate(PEM) failed: %v", err)
	}
	if !parsedPEM.IsCA {
		t.Errorf("expected IsCA=true")
	}
	if parsedPEM.CommonName != "Homelab Root CA" {
		t.Errorf("unexpected CN: %s", parsedPEM.CommonName)
	}
	if len(parsedPEM.SHA256) != 64 || len(parsedPEM.SHA1) != 40 {
		t.Errorf("unexpected fingerprint lengths: sha256=%d sha1=%d", len(parsedPEM.SHA256), len(parsedPEM.SHA1))
	}

	parsedDER, err := ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("ParseCertificate(DER) failed: %v", err)
	}
	if parsedDER.SHA256 != parsedPEM.SHA256 {
		t.Errorf("DER and PEM fingerprints differ: %s vs %s", parsedDER.SHA256, parsedPEM.SHA256)
	}
}

func TestParseCertificate_RejectsPrivateKeys(t *testing.T) {
	certPEM, _, keyPEM := generateTestCert(t, true)

	if _, err := ParseCertificate(keyPEM); err != ErrPrivateKeyRejected {
		t.Fatalf("expected ErrPrivateKeyRejected for bare private key, got %v", err)
	}

	bundled := append(append([]byte{}, certPEM...), keyPEM...)
	if _, err := ParseCertificate(bundled); err != ErrPrivateKeyRejected {
		t.Fatalf("expected ErrPrivateKeyRejected for cert+key bundle, got %v", err)
	}
}

func TestEnsureServerTLS(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	caPath := filepath.Join(dir, "ca.crt")

	fp1, err := EnsureServerTLS(certPath, keyPath, []string{"truster.example.com", "192.0.2.10"})
	if err != nil {
		t.Fatalf("EnsureServerTLS first call: %v", err)
	}
	if len(fp1) != 64 {
		t.Fatalf("expected 64-char sha256 fingerprint, got %q", fp1)
	}

	// Verify 2-tier chain: ca.crt is CA:TRUE, leaf in server.crt is CA:FALSE and verifies against ca.crt!
	caRaw, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read generated ca.crt: %v", err)
	}
	caParsed, err := ParseCertificate(caRaw)
	if err != nil || !caParsed.IsCA {
		t.Fatalf("expected valid CA:TRUE root in ca.crt, got err=%v isCA=%v", err, caParsed != nil && caParsed.IsCA)
	}

	chainRaw, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read server.crt: %v", err)
	}
	leafBlock, _ := pem.Decode(chainRaw)
	leafCert, err := x509.ParseCertificate(leafBlock.Bytes)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	if leafCert.IsCA {
		t.Fatalf("leaf cert must have IsCA=false for Firefox/browser compatibility")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caRaw) {
		t.Fatalf("failed to append ca.crt to CertPool")
	}
	if _, err := leafCert.Verify(x509.VerifyOptions{
		DNSName: "truster.example.com",
		Roots:   roots,
	}); err != nil {
		t.Fatalf("leaf cert failed chain verification against ca.crt: %v", err)
	}

	// Second call must reuse existing certificate with identical fingerprint
	fp2, err := EnsureServerTLS(certPath, keyPath, []string{"truster.example.com", "192.0.2.10"})
	if err != nil {
		t.Fatalf("EnsureServerTLS second call: %v", err)
	}
	if fp1 != fp2 {
		t.Fatalf("expected reused TLS fingerprint %s, got %s", fp1, fp2)
	}
}
