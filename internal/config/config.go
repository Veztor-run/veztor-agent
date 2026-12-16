// Package config loads and validates the agent configuration (YAML file + environment overrides).
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	DefaultConfigPath = "/etc/veztor/agent.yaml"
	DefaultStateDir   = "/var/lib/veztor"
	DefaultName       = "server"
	maxNameLen        = 100
)

// Project is an application directory the user explicitly chose to scan. The agent never
// crawls the filesystem; only these paths are looked at. The path stays on this machine: the
// server only ever sees Name.
type Project struct {
	Path string `yaml:"path"`
	Type string `yaml:"type"` // "npm" or "composer"
	Name string `yaml:"name"` // how the project appears in Veztor
}

type Scan struct {
	System bool `yaml:"system"`
	Docker bool `yaml:"docker"`
	// DockerNames sends image tags, so people recognise their images in Veztor. On unless set to false, which also
	// keeps container names on this machine. The image's id, and whether it came from a registry or was built
	// here, are sent either way.
	DockerNames *bool     `yaml:"docker_names"`
	Projects    []Project `yaml:"projects"`
	// ContainerNames is the organization's choice in Veztor, as the server last reported it: off until someone
	// there turns it on. It is not a setting of this file.
	ContainerNames bool `yaml:"-"`
}

// SendDockerNames reports whether image tags may be sent (the default).
func (s Scan) SendDockerNames() bool { return s.DockerNames == nil || *s.DockerNames }

// SendContainerNames reports whether container names may be sent: only when allowed in Veztor, and not refused here.
func (s Scan) SendContainerNames() bool { return s.ContainerNames && s.SendDockerNames() }

type Config struct {
	ServerURL string `yaml:"server_url"`
	// Name is how this server appears in Veztor. It is sent instead of the machine's hostname,
	// which can reveal more than people expect (customer names, internal naming schemes).
	Name     string `yaml:"name"`
	StateDir string `yaml:"state_dir"`
	// AllowInsecureHTTP permits plain http:// to a non-loopback host. Intended for private test
	// networks only; the default (false) refuses to send credentials without TLS.
	AllowInsecureHTTP bool `yaml:"allow_insecure_http"`
	Scan              Scan `yaml:"scan"`
}

// Default returns the configuration used when no file exists.
func Default() Config {
	return Config{StateDir: DefaultStateDir, Name: DefaultName, Scan: Scan{System: true}}
}

// Load reads path (a missing file is not an error: defaults apply) and then applies
// environment overrides: VEZTOR_SERVER_URL, VEZTOR_STATE_DIR.
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("parse %s: %w", path, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return cfg, fmt.Errorf("read %s: %w", path, err)
	}
	if v := os.Getenv("VEZTOR_SERVER_URL"); v != "" {
		cfg.ServerURL = v
	}
	if v := os.Getenv("VEZTOR_STATE_DIR"); v != "" {
		cfg.StateDir = v
	}
	if cfg.StateDir == "" {
		cfg.StateDir = DefaultStateDir
	}
	cfg.Name = strings.TrimSpace(cfg.Name)
	if cfg.Name == "" {
		cfg.Name = DefaultName
	}
	for i := range cfg.Scan.Projects {
		p := &cfg.Scan.Projects[i]
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" {
			p.Name = fmt.Sprintf("%s project %d", p.Type, i+1)
		}
	}
	return cfg, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Validate checks the settings that must hold before the agent talks to the server.
func (c Config) Validate() error {
	u, err := url.Parse(c.ServerURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("server_url %q is not a valid URL", c.ServerURL)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(u.Hostname()) && !c.AllowInsecureHTTP {
			return errors.New("server_url uses http:// to a non-local host; use https:// (or set allow_insecure_http for a private test network)")
		}
	default:
		return fmt.Errorf("server_url scheme %q is not supported", u.Scheme)
	}
	if len(c.Name) > maxNameLen {
		return fmt.Errorf("name must be at most %d characters", maxNameLen)
	}
	for _, p := range c.Scan.Projects {
		if len(p.Name) > maxNameLen {
			return fmt.Errorf("scan.projects: name for %s must be at most %d characters", p.Path, maxNameLen)
		}
		if p.Type != "npm" && p.Type != "composer" {
			return fmt.Errorf("scan.projects: unsupported type %q for %s (use npm or composer)", p.Type, p.Path)
		}
		if !strings.HasPrefix(p.Path, "/") {
			return fmt.Errorf("scan.projects: path %q must be absolute", p.Path)
		}
	}
	return nil
}
