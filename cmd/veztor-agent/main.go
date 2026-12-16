// veztor-agent: lightweight inventory agent. Makes outbound HTTPS requests only; it never
// opens a listening port and never executes instructions received from the server. The one command
// that changes the machine, `patch --apply`, runs only when a person starts it, and re-checks
// everything the server says against the machine first.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/Veztor-run/veztor-agent/internal/collector"
	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/identity"
	"github.com/Veztor-run/veztor-agent/internal/limits"
	"github.com/Veztor-run/veztor-agent/internal/scheduler"
	"github.com/Veztor-run/veztor-agent/internal/transport"
	"github.com/Veztor-run/veztor-agent/internal/version"
)

const (
	exitOK       = 0
	exitFailure  = 1
	exitUsage    = 2
	exitRevoked  = 3 // systemd unit uses RestartPreventExitStatus=3
	envTokenName = "VEZTOR_ENROLL_TOKEN"
)

func main() {
	limits.Apply()
	if len(os.Args) < 2 {
		usage()
		os.Exit(exitUsage)
	}
	var code int
	switch os.Args[1] {
	case "enroll":
		code = cmdEnroll(os.Args[2:])
	case "run":
		code = cmdRun(os.Args[2:], false)
	case "once":
		code = cmdRun(os.Args[2:], true)
	case "preview":
		code = cmdPreview(os.Args[2:])
	case "patch":
		code = cmdPatch(os.Args[2:], os.Stdin, os.Stdout)
	case "version", "--version":
		fmt.Println("veztor-agent", version.Version)
	default:
		usage()
		code = exitUsage
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprint(os.Stderr, `Usage: veztor-agent <command> [flags]

Commands:
  enroll   Register this host using a one-time enrollment token
  run      Run continuously, sending heartbeats (use under systemd)
  once     Send a single heartbeat and exit
  preview  Print exactly what would be sent, without sending anything
  patch    Show, and with --apply install, the package upgrades that fix known vulnerabilities
  version  Print the version

Common flags:
  --config PATH   Configuration file (default `+config.DefaultConfigPath+`)

patch flags:
  --apply         Actually upgrade (needs root). Without it, only the plan is shown.
  --yes           Do not ask for confirmation (for unattended use)

enroll flags:
  --server URL    SaaS base URL (or set server_url / VEZTOR_SERVER_URL)
  --token TOKEN   Enrollment token (prefer the `+envTokenName+` environment variable,
                  which keeps the token out of the process list)
`)
}

func logger() *slog.Logger { return slog.New(slog.NewTextHandler(os.Stderr, nil)) }

func loadConfig(path string) (config.Config, bool) {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return cfg, false
	}
	return cfg, true
}

func cmdEnroll(args []string) int {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "config file")
	server := fs.String("server", "", "SaaS base URL")
	token := fs.String("token", "", "enrollment token")
	_ = fs.Parse(args)

	cfg, ok := loadConfig(*cfgPath)
	if !ok {
		return exitFailure
	}
	if *server != "" {
		cfg.ServerURL = *server
	}
	tok := *token
	if tok == "" {
		tok = os.Getenv(envTokenName)
	}
	if tok == "" {
		fmt.Fprintf(os.Stderr, "error: provide the enrollment token with --token or %s\n", envTokenName)
		return exitUsage
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitUsage
	}
	if existing, err := identity.Load(cfg.StateDir); err == nil {
		fmt.Fprintf(os.Stderr, "error: already enrolled as agent %s (state in %s). Remove that directory to enroll again.\n", existing.AgentID, cfg.StateDir)
		return exitFailure
	}

	priv, pub, err := identity.NewKeypair()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: generating keypair:", err)
		return exitFailure
	}
	resp, err := transport.New(cfg.ServerURL, version.Version).Enroll(context.Background(), transport.EnrollRequest{
		Token: tok, PublicKey: pub, Hostname: cfg.Name, OS: collector.OSName(), AgentVersion: version.Version,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFailure
	}
	st := &identity.State{ServerURL: cfg.ServerURL, AgentID: resp.AgentID, Secret: resp.Secret}
	st.SetKey(priv)
	if err := identity.Save(cfg.StateDir, st); err != nil {
		fmt.Fprintln(os.Stderr, "error: saving credentials:", err)
		return exitFailure
	}
	fmt.Printf("Enrolled as agent %s. Credentials stored in %s (owner-only).\n", resp.AgentID, cfg.StateDir)
	return exitOK
}

func cmdRun(args []string, once bool) int {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "config file")
	_ = fs.Parse(args)
	log := logger()

	cfg, ok := loadConfig(*cfgPath)
	if !ok {
		return exitFailure
	}
	st, err := identity.Load(cfg.StateDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFailure
	}
	if cfg.ServerURL == "" {
		cfg.ServerURL = st.ServerURL
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitUsage
	}
	key, err := st.Key()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFailure
	}
	client := transport.New(cfg.ServerURL, version.Version)
	client.AgentKey, client.Secret = key, st.Secret
	agent := &scheduler.Agent{Cfg: cfg, State: st, Client: client, Version: version.Version, Log: log}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if once {
		if err := agent.Beat(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			if errors.Is(err, scheduler.ErrStopped) {
				return exitRevoked
			}
			return exitFailure
		}
		fmt.Println("heartbeat sent")
		return exitOK
	}

	log.Info("agent starting", "version", version.Version, "agent_id", st.AgentID, "server", cfg.ServerURL)
	if err := agent.Run(ctx); err != nil {
		log.Error("stopping", "error", err)
		if errors.Is(err, scheduler.ErrStopped) {
			return exitRevoked
		}
		return exitFailure
	}
	return exitOK
}

// cmdPreview collects once and prints the request bodies the agent would send, built by the same code
// that sends them. It needs no enrollment and makes no network connection. Snapshots are shown before
// gzip compression; heartbeats also carry a sequence number, shown here as 0.
func cmdPreview(args []string) int {
	fs := flag.NewFlagSet("preview", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "config file")
	_ = fs.Parse(args)

	cfg, ok := loadConfig(*cfgPath)
	if !ok {
		return exitFailure
	}
	// Whether container names are allowed is known from the last heartbeat, if this user may read the state.
	if st, err := identity.Load(cfg.StateDir); err == nil {
		cfg.Scan.ContainerNames = st.ContainerNames
	}
	col := collector.Collect(context.Background(), cfg)
	hb, _ := scheduler.NewHeartbeat(cfg, version.Version, col, nil)

	fmt.Println("# Enrollment (once): the one-time token, a public key, and these fields")
	printJSON(transport.EnrollRequest{Hostname: cfg.Name, OS: collector.OSName(), AgentVersion: version.Version}, "token", "public_key")
	fmt.Println("\n# Heartbeat (every few minutes): POST /api/agent/v1/heartbeat")
	printRaw(transport.HeartbeatBody(hb))
	for _, a := range col.Assets {
		body, err := transport.InventoryBody(col.CollectedAt, a)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return exitFailure
		}
		fmt.Printf("\n# Inventory for %q (only when it changes): POST /api/agent/v1/inventory\n", a.DisplayName)
		printRaw(body)
	}
	return exitOK
}

// printJSON prints v without the named keys (secrets that preview has no business showing).
func printJSON(v any, omit ...string) {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range omit {
		delete(m, k)
	}
	b, _ = json.Marshal(m)
	printRaw(b)
}

func printRaw(b []byte) {
	var out bytes.Buffer
	if json.Indent(&out, b, "", "  ") != nil {
		os.Stdout.Write(b)
	} else {
		out.WriteTo(os.Stdout)
	}
	fmt.Println()
}
