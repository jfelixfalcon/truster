package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"truster/internal/model"
)

// TrustStore abstracts OS-native root certificate store operations.
type TrustStore interface {
	Name() string
	// ListManaged returns the lowercase SHA-256 fingerprints of Truster-managed certs
	// verified to be currently present in the OS trust store.
	ListManaged() ([]string, error)
	// Install adds or updates a managed certificate in the OS trust store.
	Install(cert model.ManifestCert) error
	// Remove deletes a Truster-managed certificate by its SHA-256 fingerprint.
	Remove(sha256 string) error
	// Refresh rebuilds OS trust bundles after a batch of changes (no-op on OSes without a rebuild step).
	Refresh() error
}

// ManagedEntry tracks metadata for a certificate installed by Truster so we never
// accidentally modify or remove system-provided root CAs.
type ManagedEntry struct {
	Name        string    `json:"name"`
	SHA256      string    `json:"sha256"`
	SHA1        string    `json:"sha1"`
	FilePath    string    `json:"file_path"`
	IsCA        bool      `json:"is_ca"`
	InstalledAt time.Time `json:"installed_at"`
}

// LocalState persists the index of Truster-managed certificates on the endpoint.
type LocalState struct {
	Managed map[string]ManagedEntry `json:"managed"` // keyed by lowercase SHA-256
}

func loadLocalState(statePath string) (*LocalState, error) {
	st := &LocalState{Managed: make(map[string]ManagedEntry)}
	raw, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, st); err != nil {
		return nil, err
	}
	if st.Managed == nil {
		st.Managed = make(map[string]ManagedEntry)
	}
	return st, nil
}

func saveLocalState(statePath string, st *LocalState) error {
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(statePath, append(raw, '\n'), 0o600)
}
