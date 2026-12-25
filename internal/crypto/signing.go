package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/crypto/argon2"

	"truster/internal/model"
)

// Signer holds the server's Ed25519 manifest signing keypair.
type Signer struct {
	Private ed25519.PrivateKey
	Public  ed25519.PublicKey
	KeyID   string
}

// LoadOrCreateSigner loads an Ed25519 seed/key from path or generates a new one (0600).
func LoadOrCreateSigner(keyPath string) (*Signer, error) {
	if raw, err := os.ReadFile(keyPath); err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, errors.New("corrupted Ed25519 signing key file")
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := priv.Public().(ed25519.PublicKey)
		return &Signer{
			Private: priv,
			Public:  pub,
			KeyID:   PublicKeyID(pub),
		}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read signing key: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir signing key dir: %w", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate Ed25519 key: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"
	if err := os.WriteFile(keyPath, []byte(encoded), 0o600); err != nil {
		return nil, fmt.Errorf("write signing key: %w", err)
	}

	return &Signer{
		Private: priv,
		Public:  pub,
		KeyID:   PublicKeyID(pub),
	}, nil
}

// PublicKeyBase64 returns the standard base64 encoded Ed25519 public key.
func (s *Signer) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(s.Public)
}

// PublicKeyID returns a short stable identifier derived from SHA-256(public key).
func PublicKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// SignManifest canonically serializes a ManifestPayload and signs its exact JSON bytes.
func (s *Signer) SignManifest(payload model.ManifestPayload) (*model.SignedManifest, error) {
	// Ensure deterministic certificate ordering by SHA-256 fingerprint.
	certs := make([]model.ManifestCert, len(payload.Certificates))
	copy(certs, payload.Certificates)
	sort.Slice(certs, func(i, j int) bool {
		return certs[i].SHA256 < certs[j].SHA256
	})
	payload.Certificates = certs

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal manifest payload: %w", err)
	}
	sig := ed25519.Sign(s.Private, rawPayload)
	return &model.SignedManifest{
		Payload:   json.RawMessage(rawPayload),
		Signature: base64.StdEncoding.EncodeToString(sig),
		KeyID:     s.KeyID,
	}, nil
}

// VerifyManifest verifies the Ed25519 signature over the exact raw Payload bytes and parses the payload.
func VerifyManifest(signed *model.SignedManifest, pubKeyB64 string) (*model.ManifestPayload, error) {
	if signed == nil || len(signed.Payload) == 0 || signed.Signature == "" {
		return nil, errors.New("empty signed manifest")
	}
	pubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pubKeyB64))
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid pinned Ed25519 public key")
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signed.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("invalid manifest signature encoding")
	}

	pub := ed25519.PublicKey(pubBytes)
	if !ed25519.Verify(pub, signed.Payload, sigBytes) {
		return nil, errors.New("manifest Ed25519 signature verification failed")
	}

	var payload model.ManifestPayload
	if err := json.Unmarshal(signed.Payload, &payload); err != nil {
		return nil, fmt.Errorf("decode verified manifest payload: %w", err)
	}
	return &payload, nil
}

// RandomHex returns n cryptographically random bytes encoded as lowercase hex.
func RandomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// RandomToken returns a URL-safe high-entropy random token with prefix (e.g. "trst_...").
func RandomToken(prefix string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// HashToken hashes a bearer/enrollment/session token with SHA-256 for storage.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Argon2id parameters tuned for responsive verification on Raspberry Pi ARM while remaining strong.
const (
	argonTime    uint32 = 2
	argonMemory  uint32 = 32 * 1024 // 32 MiB
	argonThreads uint8  = 2
	argonKeyLen  uint32 = 32
)

// HashPassword hashes a plaintext password with Argon2id and a random 16-byte salt.
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword verifies a plaintext password against a stored Argon2id PHC string.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var memory, timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	actual := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}
