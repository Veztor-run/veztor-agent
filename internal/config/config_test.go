package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateServerURL(t *testing.T) {
	cases := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{"https ok", Config{ServerURL: "https://app.example.com"}, ""},
		{"http loopback ok", Config{ServerURL: "http://127.0.0.1:3100"}, ""},
		{"http localhost ok", Config{ServerURL: "http://localhost:3100"}, ""},
		{"http remote refused", Config{ServerURL: "http://app.example.com"}, "non-local"},
		{"http remote allowed with flag", Config{ServerURL: "http://10.0.0.5", AllowInsecureHTTP: true}, ""},
		{"missing", Config{}, "not a valid URL"},
		{"bad scheme", Config{ServerURL: "ftp://x.example.com"}, "not supported"},
		{"bad project type", Config{ServerURL: "https://a.example.com", Scan: Scan{Projects: []Project{{Path: "/srv/a", Type: "pip"}}}}, "unsupported type"},
		{"python project ok", Config{ServerURL: "https://a.example.com", Scan: Scan{Projects: []Project{{Path: "/srv/a", Type: "python"}}}}, ""},
		{"go project ok", Config{ServerURL: "https://a.example.com", Scan: Scan{Projects: []Project{{Path: "/srv/a", Type: "go"}}}}, ""},
		{"rust project ok", Config{ServerURL: "https://a.example.com", Scan: Scan{Projects: []Project{{Path: "/srv/a", Type: "rust"}}}}, ""},
		{"cargo is called rust", Config{ServerURL: "https://a.example.com", Scan: Scan{Projects: []Project{{Path: "/srv/a", Type: "cargo"}}}}, "use npm, composer, python, go or rust"},
		{"relative project path", Config{ServerURL: "https://a.example.com", Scan: Scan{Projects: []Project{{Path: "srv/a", Type: "npm"}}}}, "absolute"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.cfg.Validate()
			if c.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("want error containing %q, got %v", c.wantErr, err)
			}
		})
	}
}

func TestLoadNamesDefaultToNeutralLabels(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.yaml")
	yaml := "server_url: https://a.example.com\nscan:\n  projects:\n    - path: /srv/a\n      type: npm\n    - path: /srv/b\n      type: composer\n      name: \" shop \"\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Name != DefaultName || cfg.Scan.Projects[0].Name != "npm project 1" || cfg.Scan.Projects[1].Name != "shop" {
		t.Fatalf("names: %q %+v", cfg.Name, cfg.Scan.Projects)
	}
	cfg.Name = strings.Repeat("x", maxNameLen+1)
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Fatalf("long name accepted: %v", err)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("VEZTOR_SERVER_URL", "")
	t.Setenv("VEZTOR_STATE_DIR", "")

	cfg, err := Load(filepath.Join(dir, "missing.yaml"))
	if err != nil || !cfg.Scan.System || cfg.StateDir != DefaultStateDir {
		t.Fatalf("missing file should yield defaults, got %+v, %v", cfg, err)
	}

	path := filepath.Join(dir, "agent.yaml")
	yaml := "server_url: https://a.example.com\nscan:\n  system: false\n  docker: true\n  projects:\n    - path: /srv/app\n      type: npm\n"
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VEZTOR_STATE_DIR", "/tmp/state")
	cfg, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Scan.System || !cfg.Scan.Docker || len(cfg.Scan.Projects) != 1 || cfg.StateDir != "/tmp/state" {
		t.Fatalf("unexpected config: %+v", cfg)
	}

	if err := os.WriteFile(path, []byte("scan: [not a map"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected parse error")
	}
}
