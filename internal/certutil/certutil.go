package certutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrPrivateKeyRejected = errors.New("private keys must never be uploaded; provide only the public certificate")
	ErrInvalidCertificate = errors.New("input is not a valid X.509 PEM or DER certificate")
)

// ParsedCert holds normalized PEM and extracted X.509 metadata.
type ParsedCert struct {
	PEM         string
	SHA256      string
	SHA1        string
	Subject     string
	CommonName  string
	Issuer      string
	Serial      string
	NotBefore   time.Time
	NotAfter    time.Time
	IsCA        bool
	DNSNames    []string
	IPAddresses []string
	KeyAlgo     string
}

// ParseCertificate validates and parses a single public X.509 certificate in PEM or DER format.
// It explicitly rejects any input containing a private key block.
func ParseCertificate(raw []byte) (*ParsedCert, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, ErrInvalidCertificate
	}

	// Hard security guardrail: reject private keys even if bundled with a certificate.
	upper := strings.ToUpper(string(trimmed))
	if strings.Contains(upper, "PRIVATE KEY") || strings.Contains(upper, "PGP PRIVATE") {
		return nil, ErrPrivateKeyRejected
	}

	var derBytes []byte
	if bytes.Contains(trimmed, []byte("-----BEGIN")) {
		rest := trimmed
		var certBlock *pem.Block
		for len(rest) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if strings.Contains(strings.ToUpper(block.Type), "PRIVATE KEY") {
				return nil, ErrPrivateKeyRejected
			}
			if block.Type == "CERTIFICATE" || block.Type == "TRUSTED CERTIFICATE" || block.Type == "X509 CERTIFICATE" {
				if certBlock != nil {
					return nil, errors.New("upload one certificate per entry (multiple CERTIFICATE blocks detected)")
				}
				certBlock = block
			}
		}
		if certBlock == nil {
			return nil, ErrInvalidCertificate
		}
		derBytes = certBlock.Bytes
	} else {
		// Treat as raw DER bytes.
		derBytes = trimmed
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCertificate, err)
	}

	canonicalPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})

	fp256 := sha256.Sum256(cert.Raw)
	fp1 := sha1.Sum(cert.Raw)

	ips := make([]string, 0, len(cert.IPAddresses))
	for _, ip := range cert.IPAddresses {
		ips = append(ips, ip.String())
	}
	dnsNames := make([]string, len(cert.DNSNames))
	copy(dnsNames, cert.DNSNames)

	subject := cert.Subject.String()
	if subject == "" && cert.Subject.CommonName != "" {
		subject = "CN=" + cert.Subject.CommonName
	}
	issuer := cert.Issuer.String()
	if issuer == "" && cert.Issuer.CommonName != "" {
		issuer = "CN=" + cert.Issuer.CommonName
	}

	return &ParsedCert{
		PEM:         string(canonicalPEM),
		SHA256:      hex.EncodeToString(fp256[:]),
		SHA1:        hex.EncodeToString(fp1[:]),
		Subject:     subject,
		CommonName:  cert.Subject.CommonName,
		Issuer:      issuer,
		Serial:      strings.ToUpper(cert.SerialNumber.Text(16)),
		NotBefore:   cert.NotBefore.UTC(),
		NotAfter:    cert.NotAfter.UTC(),
		IsCA:        cert.IsCA,
		DNSNames:    dnsNames,
		IPAddresses: ips,
		KeyAlgo:     cert.PublicKeyAlgorithm.String(),
	}, nil
}

// FingerprintSHA256 computes the lowercase hex SHA-256 fingerprint of a DER certificate.
func FingerprintSHA256(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// EnsureServerTLS ensures a browser-compliant 2-tier TLS certificate chain exists at certPath/keyPath.
// If missing, it generates:
//   - ca.crt / ca.key: an internal Root CA (CA:TRUE, CertSign|CRLSign, valid 10 years) in the same directory
//   - server.crt / server.key: a leaf server cert (CA:FALSE, ServerAuth, valid 820 days) signed by ca.crt
//
// server.crt contains the full chain (leaf + CA) so Nginx and Go serve it cleanly.
// Returns the lowercase hex SHA-256 fingerprint of the leaf certificate.
func EnsureServerTLS(certPath, keyPath string, extraHosts []string) (string, error) {
	if _, err := os.Stat(certPath); err == nil {
		if _, kerr := os.Stat(keyPath); kerr == nil {
			raw, err := os.ReadFile(certPath)
			if err != nil {
				return "", fmt.Errorf("read existing TLS cert: %w", err)
			}
			block, _ := pem.Decode(raw)
			if block == nil {
				return "", errors.New("invalid existing TLS cert PEM")
			}
			return FingerprintSHA256(block.Bytes), nil
		}
	}

	tlsDir := filepath.Dir(certPath)
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir tls dir: %w", err)
	}

	caCertPath := filepath.Join(tlsDir, "ca.crt")
	caKeyPath := filepath.Join(tlsDir, "ca.key")

	caCert, caKey, caPEM, err := loadOrCreateInternalCA(caCertPath, caKeyPath)
	if err != nil {
		return "", fmt.Errorf("ensure internal root CA: %w", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", fmt.Errorf("generate ECDSA leaf key: %w", err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return "", fmt.Errorf("generate leaf serial: %w", err)
	}

	dnsSet := map[string]struct{}{
		"localhost":     {},
		"truster.local": {},
	}
	ipSet := map[string]net.IP{
		"127.0.0.1": net.ParseIP("127.0.0.1"),
		"::1":       net.ParseIP("::1"),
	}

	if hn, err := os.Hostname(); err == nil && hn != "" {
		dnsSet[hn] = struct{}{}
	}
	// Include local non-loopback LAN IPs so agents connecting over LAN see matching SANs.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLoopback() {
				if ip4 := ipNet.IP.To4(); ip4 != nil {
					ipSet[ip4.String()] = ip4
				}
			}
		}
	}

	commonName := "Truster Server"
	for _, h := range extraHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			ipSet[ip.String()] = ip
		} else {
			dnsSet[h] = struct{}{}
			if commonName == "Truster Server" {
				commonName = h
			}
		}
	}

	dnsNames := make([]string, 0, len(dnsSet))
	for d := range dnsSet {
		dnsNames = append(dnsNames, d)
	}
	ips := make([]net.IP, 0, len(ipSet))
	for _, ip := range ipSet {
		ips = append(ips, ip)
	}

	leafSKI, err := computeSubjectKeyID(&priv.PublicKey)
	if err != nil {
		return "", err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Truster Local Trust Authority"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(820 * 24 * time.Hour), // < 825 days for Safari/macOS/Chrome/Firefox compliance
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          leafSKI,
		AuthorityKeyId:        caCert.SubjectKeyId,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return "", fmt.Errorf("create server leaf cert: %w", err)
	}

	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	fullChainPEM := append(append([]byte{}, leafPEM...), caPEM...)

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("marshal EC key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	if err := os.WriteFile(certPath, fullChainPEM, 0o644); err != nil {
		return "", fmt.Errorf("write TLS cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "", fmt.Errorf("write TLS key: %w", err)
	}

	return FingerprintSHA256(der), nil
}

func loadOrCreateInternalCA(caCertPath, caKeyPath string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	if certRaw, err := os.ReadFile(caCertPath); err == nil {
		if keyRaw, kerr := os.ReadFile(caKeyPath); kerr == nil {
			cBlock, _ := pem.Decode(certRaw)
			kBlock, _ := pem.Decode(keyRaw)
			if cBlock != nil && kBlock != nil {
				cert, err1 := x509.ParseCertificate(cBlock.Bytes)
				key, err2 := x509.ParseECPrivateKey(kBlock.Bytes)
				if err1 == nil && err2 == nil {
					return cert, key, certRaw, nil
				}
			}
		}
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, nil, err
	}
	ski, err := computeSubjectKeyID(&caKey.PublicKey)
	if err != nil {
		return nil, nil, nil, err
	}

	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Truster Internal Root CA",
			Organization: []string{"Truster Local Trust Authority"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SubjectKeyId:          ski,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, nil, nil, err
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyBytes, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, err
	}
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyBytes})

	if err := os.WriteFile(caCertPath, caPEM, 0o644); err != nil {
		return nil, nil, nil, err
	}
	if err := os.WriteFile(caKeyPath, caKeyPEM, 0o600); err != nil {
		return nil, nil, nil, err
	}
	return caCert, caKey, caPEM, nil
}

func computeSubjectKeyID(pub any) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(spki)
	return sum[:20], nil
}
