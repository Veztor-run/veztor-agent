// Package identity stores the agent's credentials: its Ed25519 private key (which never leaves
// the host), the API secret issued at enrollment, and the heartbeat sequence counter.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const fileName = "identity.json"

type State struct {
	ServerURL  string `json:"server_url"`
	AgentID    string `json:"agent_id"`
	Secret     string `json:"secret"`
	PrivateKey string `json:"private_key"` // base64 of the 64-byte Ed25519 private key
	Seq        int64  `json:"seq"`
	// ContainerNames is the last answer of the server about whether container names may be sent.
	ContainerNames bool `json:"container_names,omitempty"`
}

var ErrNotEnrolled = errors.New("agent is not enrolled; run 'veztor-agent enroll' first")

// NewKeypair generates a fresh Ed25519 keypair. The public key is returned base64-encoded (raw
// 32 bytes), the format the server expects.
func NewKeypair() (ed25519.PrivateKey, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	return priv, base64.StdEncoding.EncodeToString(pub), nil
}

func (s *State) Key() (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(s.PrivateKey)
	if err != nil || len(raw) != ed25519.PrivateKeySize {
		return nil, errors.New("stored private key is invalid")
	}
	return ed25519.PrivateKey(raw), nil
}

func (s *State) SetKey(k ed25519.PrivateKey) { s.PrivateKey = base64.StdEncoding.EncodeToString(k) }

// Load reads the identity file from dir. A missing file returns ErrNotEnrolled.
func Load(dir string) (*State, error) {
	data, err := os.ReadFile(filepath.Join(dir, fileName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("identity file is corrupt: %w", err)
	}
	if s.AgentID == "" || s.Secret == "" || s.PrivateKey == "" {
		return nil, errors.New("identity file is incomplete")
	}
	return &s, nil
}

// Save writes the identity atomically with owner-only permissions (dir 0700, file 0600).
func Save(dir string, s *State) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".identity-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, fileName))
}
