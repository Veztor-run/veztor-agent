package identity

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundTripAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	priv, pub, err := NewKeypair()
	if err != nil || pub == "" {
		t.Fatal(err)
	}
	st := &State{ServerURL: "https://a.example.com", AgentID: "agent-1", Secret: "rsc_agent_x", Seq: 7}
	st.SetKey(priv)
	if err := Save(dir, st); err != nil {
		t.Fatal(err)
	}

	di, _ := os.Stat(dir)
	if di.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode = %v, want 0700", di.Mode().Perm())
	}
	fi, _ := os.Stat(filepath.Join(dir, fileName))
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("identity file mode = %v, want 0600", fi.Mode().Perm())
	}

	got, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := got.Key()
	if err != nil || !key.Equal(priv) || got.Seq != 7 || got.AgentID != "agent-1" {
		t.Fatalf("round trip mismatch: %+v %v", got, err)
	}
	msg := []byte("hello")
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), msg, ed25519.Sign(key, msg)) {
		t.Fatal("restored key does not sign correctly")
	}
}

func TestLoadErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("want ErrNotEnrolled, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error for corrupt file")
	}
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte(`{"agent_id":"a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Fatal("expected error for incomplete file")
	}
}

func TestSaveLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	priv, _, _ := NewKeypair()
	st := &State{AgentID: "a", Secret: "s"}
	st.SetKey(priv)
	for i := 0; i < 3; i++ {
		if err := Save(dir, st); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected only identity.json, got %d entries", len(entries))
	}
}
