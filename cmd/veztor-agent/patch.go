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

// printPlan explains the plan in plain words, grouped by what the person should do. Package names
// and versions are shown for whoever does the work; the headings say what to do without them.
func printPlan(w io.Writer, plan patcher.Plan, apply bool) {
	if len(plan.Items) == 0 {
		fmt.Fprintln(w, "Veztor knows of no package fixes for this server. Nothing to do.")
		return
	}
	n := len(plan.Items)
	fmt.Fprintf(w, "Veztor knows of security fixes for %d %s on this server.\n", n, plural(n, "package", "packages"))
	step := 0
	head := func(title string) {
		step++
		fmt.Fprintf(w, "\n%d. %s\n", step, title)
	}

	ups := plan.ByKind(patcher.KindUpgrade)
	if len(ups) > 0 {
		head(fmt.Sprintf("Upgrade %d %s", len(ups), plural(len(ups), "package", "packages")))
		if apply {
			fmt.Fprintln(w, "   This command does it, after you confirm:")
		} else {
			fmt.Fprintln(w, "   sudo veztor-agent patch --apply does it, after you confirm:")
		}
		for _, it := range ups {
			fmt.Fprintf(w, "     %s  %s -> %s  (%s)\n", it.Package, it.Installed, it.Candidate, strings.Join(it.Advisories, ", "))
		}
		if len(plan.Changes) > 0 {
			fmt.Fprintln(w, "   apt would make these changes (a simulation; nothing is installed yet):")
			for _, c := range plan.Changes {
				fmt.Fprintln(w, "     "+c)
			}
		}
		if apply {
			fmt.Fprintln(w, "   This uses your current package lists; --apply refreshes them first and checks again.")
		}
	} else {
		fmt.Fprintln(w, "\nNothing can be upgraded automatically right now. Here is what you can do:")
	}

	if left := plan.ByKind(patcher.KindLeftover); len(left) > 0 {
		head(fmt.Sprintf("Remove %d %s left over from an older version of the system", len(left), plural(len(left), "package", "packages")))
		fmt.Fprintln(w, "   None of your package sources offer them any more, so no update will ever reach them.")
		var free, used []patcher.Item
		for _, it := range left {
			if len(it.UsedBy) == 0 {
				free = append(free, it)
			} else {
				used = append(used, it)
			}
		}
		if len(free) > 0 {
			fmt.Fprintf(w, "   Nothing on this server needs %s, so %s can go. apt shows what it removes and asks first:\n",
				plural(len(free), "this one", "these"), plural(len(free), "it", "they"))
			fmt.Fprintln(w, "     sudo apt remove "+names(free))
			if len(plan.RemoveAlso) > 0 {
				fmt.Fprintf(w, "   apt says this also removes %s, which %s on them. Answer no if you still use %s.\n",
					strings.Join(plan.RemoveAlso, ", "), plural(len(plan.RemoveAlso), "depends", "depend"), plural(len(plan.RemoveAlso), "it", "them"))
			}
		}
		if len(used) > 0 {
			fmt.Fprintf(w, "   %s still used by another program. Update or remove that program first, then remove %s:\n",
				plural(len(used), "This one is", "These are"), plural(len(used), "it", "them"))
			width := 0
			for _, it := range used {
				width = max(width, len(it.Package))
			}
			for _, it := range used {
				fmt.Fprintf(w, "     %-*s  used by %s\n", width, it.Package, strings.Join(it.UsedBy, ", "))
			}
		}
	}

	if old := plan.ByKind(patcher.KindOldKernel); len(old) > 0 {
		head("Remove files of old kernels")
		if plan.Kernel != "" {
			fmt.Fprintf(w, "   This server runs kernel %s. These belong to older kernels, so no update will reach them:\n", plan.Kernel)
		} else {
			fmt.Fprintln(w, "   These belong to older kernels this server no longer runs, so no update will reach them:")
		}
		fmt.Fprintln(w, "     sudo apt remove "+names(old))
	}

	if k := plan.ByKind(patcher.KindKernel); len(k) > 0 {
		head("Update the kernel, at a time you choose")
		fmt.Fprintf(w, "   %s It takes effect after a restart, so plan one for a quiet moment:\n", "The fix is in a newer kernel ("+names(k)+").")
		fmt.Fprintln(w, "     sudo apt update && sudo apt full-upgrade")
		fmt.Fprintln(w, "   Then restart the server.")
	}

	if wait := plan.ByKind(patcher.KindNotYet); len(wait) > 0 {
		head(fmt.Sprintf("Wait for %d %s: %s", len(wait), plural(len(wait), "fix", "fixes"), list(wait)))
		fmt.Fprintln(w, "   The fix is announced, but not yet published for your version of the system. Nothing to do now;")
		fmt.Fprintln(w, "   Veztor shows it as ready once it is out.")
	}

	if sec := plan.ByKind(patcher.KindNoSecurity); len(sec) > 0 {
		head(fmt.Sprintf("Turn on security updates (%d %s)", len(sec), plural(len(sec), "package", "packages")))
		fmt.Fprintf(w, "   The fixes for %s come from your system's security updates source, and this server\n", list(sec))
		fmt.Fprintln(w, "   does not use it. Ask whoever set up the server to add it to apt, then run this again.")
	}

	if none := plan.ByKind(patcher.KindNoNewer); len(none) > 0 {
		head(fmt.Sprintf("No update published for this system yet: %s", list(none)))
		fmt.Fprintln(w, "   Nothing to install yet. Veztor shows it as ready once there is.")
	}

	if done := plan.ByKind(patcher.KindDone); len(done) > 0 {
		head(fmt.Sprintf("Already done: %s", list(done)))
		fmt.Fprintln(w, "   Already fixed or removed here. Veztor sees it at its next check-in.")
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// names is a space-separated list for a command line. The names passed the patcher's strict
// Debian name check, so they are safe to show in a command.
func names(items []patcher.Item) string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Package
	}
	return strings.Join(out, " ")
}

// list is a comma-separated list for a sentence.
func list(items []patcher.Item) string {
	return strings.ReplaceAll(names(items), " ", ", ")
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
