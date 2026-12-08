package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/identity"
	"github.com/Veztor-run/veztor-agent/internal/patcher"
	"github.com/Veztor-run/veztor-agent/internal/transport"
	"github.com/Veztor-run/veztor-agent/internal/version"
)

// cmdPatch shows which installed packages Veztor reports as vulnerable and fixable, and with
// --apply upgrades them. It is a command a person runs; the long-running service never does this.
func cmdPatch(args []string, in io.Reader, out io.Writer) int {
	fs := flag.NewFlagSet("patch", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultConfigPath, "config file")
	apply := fs.Bool("apply", false, "install the upgrades (default: only show the plan)")
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	_ = fs.Parse(args)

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
	if *apply && os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "error: --apply changes installed packages, so it must run as root (for example: sudo veztor-agent patch --apply)")
		return exitUsage
	}
	key, err := st.Key()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFailure
	}
	client := transport.New(cfg.ServerURL, version.Version)
	client.AgentKey, client.Secret = key, st.Secret

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	items, err := client.Patches(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFailure
	}
	p := patcher.New()
	plan, err := p.Plan(ctx, items)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFailure
	}
	printPlan(out, plan, *apply)
	ups := plan.Upgrades()
	if !*apply || len(ups) == 0 {
		if !*apply && len(ups) > 0 {
			fmt.Fprintln(out, "\nNothing was changed. Run with --apply (as root) to install these upgrades.")
		}
		return exitOK
	}
	if !*yes && !confirm(in, out, fmt.Sprintf("\nUpgrade %d package(s) now?", len(ups))) {
		fmt.Fprintln(out, "Cancelled. Nothing was changed.")
		return exitOK
	}

	results, _, err := p.Apply(ctx, items)
	for _, r := range results {
		mark := "FIXED"
		if !r.Fixed {
			mark = "NOT FIXED"
		}
		fmt.Fprintf(out, "  %-10s %s  %s -> %s  (%s)\n", mark, r.Package, r.Previous, r.Now, r.Detail)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return exitFailure
	}
	fmt.Fprintln(out, "\nDone. Veztor will see the new versions at the next check-in. Programs that were already running keep using the old code until restarted; restart affected services (or reboot) to finish.")
	for _, r := range results {
		if !r.Fixed {
			return exitFailure
		}
	}
	return exitOK
}

func printPlan(w io.Writer, plan patcher.Plan, apply bool) {
	if len(plan.Items) == 0 {
		fmt.Fprintln(w, "Veztor reports no fixable package vulnerabilities for this server.")
		return
	}
	fmt.Fprintln(w, "Packages with a known fix:")
	for _, it := range plan.Items {
		if it.Status == patcher.Upgrade {
			fmt.Fprintf(w, "  UPGRADE  %s  %s -> %s  (fix is in %s; %s)\n", it.Package, it.Installed, it.Candidate, it.Fixed, strings.Join(it.Advisories, ", "))
		} else {
			fmt.Fprintf(w, "  skip     %s  %s: %s\n", it.Package, it.Installed, it.Reason)
		}
	}
	if len(plan.Changes) > 0 {
		fmt.Fprintln(w, "\napt would make these changes (simulation, nothing installed):")
		for _, c := range plan.Changes {
			fmt.Fprintln(w, "  "+c)
		}
	}
	if apply {
		fmt.Fprintln(w, "\nThis plan uses your current package lists; apply refreshes them first and re-checks.")
	}
}

func confirm(in io.Reader, out io.Writer, q string) bool {
	fmt.Fprint(out, q+" [y/N] ")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes"
}
