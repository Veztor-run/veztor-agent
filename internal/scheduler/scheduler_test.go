package scheduler

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Veztor-run/veztor-agent/internal/collector"
	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/identity"
	"github.com/Veztor-run/veztor-agent/internal/inventory"
	"github.com/Veztor-run/veztor-agent/internal/transport"
)

type fakeServer struct {
	mu          sync.Mutex
	need        []string
	invStatus   int
	uploads     []string
	hbs         []transport.Heartbeat
	secrets     []string
	handler     func(n int, hb transport.Heartbeat) (int, any)
	rotated     bool
	rotateStart int
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	f.secrets = append(f.secrets, r.Header.Get("Authorization"))
	if r.URL.Path == "/api/agent/v1/inventory" {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			http.Error(w, `{"error":"bad gzip"}`, http.StatusBadRequest)
			return
		}
		plain, _ := io.ReadAll(zr)
		var up struct {
			Asset struct {
				StableKey string `json:"stable_key"`
			} `json:"asset"`
		}
		_ = json.Unmarshal(plain, &up)
		f.uploads = append(f.uploads, up.Asset.StableKey)
		if f.invStatus != 0 {
			w.WriteHeader(f.invStatus)
			_, _ = w.Write([]byte(`{"error":"nope"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "stored", "added": 1, "removed": 0, "components": 1})
		return
	}
	if r.URL.Path == "/api/agent/v1/credentials/rotate" {
		f.rotated = true
		_ = json.NewEncoder(w).Encode(map[string]string{"secret": "rsc_agent_NEW"})
		return
	}
	var hb transport.Heartbeat
	_ = json.Unmarshal(body, &hb)
	f.hbs = append(f.hbs, hb)
	status, resp := http.StatusOK, any(map[string]any{"ok": true, "config": map[string]any{"heartbeat_interval_seconds": 300}, "need_inventory": f.need})
	if f.handler != nil {
		status, resp = f.handler(len(f.hbs), hb)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func newAgent(t *testing.T, f *fakeServer, cfg config.Config) *Agent {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.ServerURL = srv.URL
	_, priv, _ := ed25519.GenerateKey(nil)
	st := &identity.State{ServerURL: srv.URL, AgentID: "a1", Secret: "rsc_agent_OLD"}
	st.SetKey(priv)
	c := transport.New(srv.URL, "test")
	c.AgentKey, c.Secret, c.Retries, c.BaseDelay = priv, st.Secret, 0, time.Millisecond
	return &Agent{Cfg: cfg, State: st, Client: c, Version: "test", Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

func projectCfg(t *testing.T) config.Config {
	return config.Config{Scan: config.Scan{Projects: []config.Project{{Path: t.TempDir(), Type: "composer"}}}}
}

func TestSeqIncreasesAndIsPersisted(t *testing.T) {
	f := &fakeServer{}
	a := newAgent(t, f, config.Config{})
	for i := 0; i < 3; i++ {
		if err := a.Beat(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.hbs) != 3 || f.hbs[0].Seq != 1 || f.hbs[2].Seq != 3 {
		t.Fatalf("unexpected sequence: %+v", f.hbs)
	}
	saved, err := identity.Load(a.Cfg.StateDir)
	if err != nil || saved.Seq != 3 {
		t.Fatalf("seq not persisted: %+v %v", saved, err)
	}
}

func TestFailedBeatDoesNotConsumeSequenceNumber(t *testing.T) {
	f := &fakeServer{handler: func(n int, hb transport.Heartbeat) (int, any) {
		if n == 1 {
			return 500, map[string]string{"error": "boom"}
		}
		return 200, map[string]any{"ok": true}
	}}
	a := newAgent(t, f, config.Config{})
	if err := a.Beat(context.Background()); err == nil {
		t.Fatal("expected failure")
	}
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.hbs[0].Seq != 1 || f.hbs[1].Seq != 1 {
		t.Fatalf("seq should be reused after a failed beat: %+v", f.hbs)
	}
}

func TestReplayResponseJumpsSequenceForward(t *testing.T) {
	f := &fakeServer{handler: func(n int, hb transport.Heartbeat) (int, any) {
		if hb.Seq < 1_000_000 {
			return 409, map[string]string{"error": "stale"}
		}
		return 200, map[string]any{"ok": true}
	}}
	a := newAgent(t, f, config.Config{})
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if last := f.hbs[len(f.hbs)-1].Seq; last < 1_000_000 {
		t.Fatalf("seq did not jump: %d", last)
	}
}

func TestErrorsAreReportedOncePerChange(t *testing.T) {
	f := &fakeServer{}
	a := newAgent(t, f, projectCfg(t))
	for i := 0; i < 3; i++ {
		if err := a.Beat(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.hbs[0].Errors) != 1 || f.hbs[0].Errors[0].Code != "lockfile_missing" {
		t.Fatalf("first beat should report the problem: %+v", f.hbs[0].Errors)
	}
	if len(f.hbs[1].Errors) != 0 || len(f.hbs[2].Errors) != 0 {
		t.Fatal("an unchanged problem must not be re-sent every heartbeat")
	}
	// Collector status itself is still reported every time.
	if len(f.hbs[2].Collectors) == 0 {
		t.Fatal("collector statuses must be sent on every heartbeat")
	}
}

func TestRotationPersistsNewSecretBeforeUsingIt(t *testing.T) {
	f := &fakeServer{handler: func(n int, hb transport.Heartbeat) (int, any) {
		return 200, map[string]any{"ok": true, "rotate_credentials": n == 1}
	}}
	a := newAgent(t, f, config.Config{})
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	saved, _ := identity.Load(a.Cfg.StateDir)
	if !f.rotated || saved.Secret != "rsc_agent_NEW" || a.Client.Secret != "rsc_agent_NEW" {
		t.Fatalf("rotation not applied: rotated=%v saved=%q client=%q", f.rotated, saved.Secret, a.Client.Secret)
	}
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.secrets[len(f.secrets)-1]; got != "Bearer rsc_agent_NEW" {
		t.Fatalf("next request should use the new secret, got %q", got)
	}
}

func TestIntervalFromServerIsClamped(t *testing.T) {
	if clampInterval(5) != minInterval || clampInterval(999999) != maxInterval || clampInterval(0) != defaultInterval {
		t.Fatal("interval clamping is wrong")
	}
	if clampInterval(300) != 5*time.Minute {
		t.Fatal("300s should stay 5m")
	}
}

func TestRunStopsWhenRevoked(t *testing.T) {
	f := &fakeServer{handler: func(n int, hb transport.Heartbeat) (int, any) {
		return 401, map[string]string{"error": "Unauthorized"}
	}}
	a := newAgent(t, f, config.Config{})
	done := make(chan error, 1)
	go func() { done <- a.Run(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrStopped) {
			t.Fatalf("want ErrStopped, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agent did not stop after being revoked")
	}
}

func TestRunExitsCleanlyOnCancel(t *testing.T) {
	a := newAgent(t, &fakeServer{}, config.Config{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("want nil on cancel, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("agent did not stop on cancel")
	}
	_ = os.RemoveAll(a.Cfg.StateDir)
}

func (f *fakeServer) set(need []string, invStatus int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.need, f.invStatus = need, invStatus
}

func (f *fakeServer) uploaded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.uploads...)
}

// npmProject writes a lockfile and returns a config scanning it plus the asset key it will get.
func npmProject(t *testing.T) (config.Config, string) {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/express":{"version":"4.17.1"}}}`), 0o600)
	cfg := config.Config{Scan: config.Scan{Projects: []config.Project{{Path: dir, Type: "npm"}}}}
	return cfg, inventory.ProjectKey(collector.MachineID(), dir)
}

func TestUploadsOnlyWhatTheServerAsksFor(t *testing.T) {
	cfg, key := npmProject(t)
	f := &fakeServer{}
	a := newAgent(t, f, cfg)

	f.set([]string{key}, 0)
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.uploaded(); len(got) != 1 || got[0] != key {
		t.Fatalf("first beat should upload the requested asset, got %v", got)
	}

	f.set(nil, 0) // server now has this hash
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.uploaded(); len(got) != 1 {
		t.Fatalf("an unchanged asset must not be re-uploaded, got %v", got)
	}
}

func TestHeartbeatCarriesInventoryRefs(t *testing.T) {
	cfg, key := npmProject(t)
	f := &fakeServer{}
	a := newAgent(t, f, cfg)
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	refs := f.hbs[0].Inventory
	if len(refs) != 1 || refs[0].StableKey != key || refs[0].ContentHash == nil || len(*refs[0].ContentHash) != 64 {
		t.Fatalf("heartbeat must list assets with hashes: %+v", refs)
	}
}

func TestUnknownKeyRequestedByServerIsIgnored(t *testing.T) {
	cfg, _ := npmProject(t)
	f := &fakeServer{}
	a := newAgent(t, f, cfg)
	f.set([]string{"host:ffffffffffffffffffffffffffffffff"}, 0)
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.uploaded()) != 0 {
		t.Fatal("the agent must never upload something it did not collect")
	}
}

func TestUploadFailureDoesNotFailTheBeatAndIsRetried(t *testing.T) {
	cfg, key := npmProject(t)
	f := &fakeServer{}
	a := newAgent(t, f, cfg)
	f.set([]string{key}, http.StatusBadRequest)
	if err := a.Beat(context.Background()); err != nil {
		t.Fatalf("a failed upload must not fail the heartbeat: %v", err)
	}
	f.set([]string{key}, 0) // server still wants it next time
	if err := a.Beat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.uploaded(); len(got) != 2 {
		t.Fatalf("upload should be retried on the next beat, got %v", got)
	}
}

func TestStaleUploadIsSkippedQuietly(t *testing.T) {
	cfg, key := npmProject(t)
	f := &fakeServer{}
	a := newAgent(t, f, cfg)
	f.set([]string{key}, http.StatusConflict)
	if err := a.Beat(context.Background()); err != nil {
		t.Fatalf("409 on upload means 'already newer'; not an error: %v", err)
	}
}

func TestUploadRejectedCredentialsAreFatal(t *testing.T) {
	cfg, key := npmProject(t)
	f := &fakeServer{}
	a := newAgent(t, f, cfg)
	f.set([]string{key}, http.StatusUnauthorized)
	if err := a.Beat(context.Background()); !errors.Is(err, ErrStopped) {
		t.Fatalf("want ErrStopped, got %v", err)
	}
}
