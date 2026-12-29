package patcher

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/transport"
)

// fakeRunner answers apt/dpkg calls from a table and records every command run. Version
// comparison uses the real dpkg when available, else a trivial string compare.
type fakeRunner struct {
	installed map[string]string // pkg -> "bin\tsrc"
	policy    map[string]string // pkg -> candidate binary version
	source    map[string]string // pkg=ver -> source version
	calls     [][]string
	installOK bool
	afterSrc  map[string]string // pkg -> source version once installed
	done      bool
	obsolete  map[string]bool   // pkg -> no apt source offers it (policy lists only the dpkg status file)
	security  bool              // apt has a -security source
	rdeps     map[string]string // pkg -> installed reverse dependencies, one per line ("|x" = alternative)
	removeSim string            // output of apt-get -s remove
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	switch {
	case strings.HasSuffix(name, "dpkg-query"):
		pkg := args[len(args)-1]
		if f.done {
			if s, ok := f.afterSrc[pkg]; ok {
				return "ii \t" + s + "\t" + s + "\n", nil
			}
		}
		v, ok := f.installed[pkg]
		if !ok {
			return "", errors.New("not found")
		}
		return "ii \t" + v + "\n", nil
	case strings.HasSuffix(name, "apt-cache") && args[0] == "policy" && len(args) == 1:
		if f.security {
			return "Package files:\n 500 http://security.debian.org/debian-security trixie-security/main amd64 Packages\n", nil
		}
		return "Package files:\n 500 http://deb.debian.org/debian trixie/main amd64 Packages\n", nil
	case strings.HasSuffix(name, "apt-cache") && args[0] == "policy":
		c, ok := f.policy[args[1]]
		if !ok {
			return "", errors.New("unknown")
		}
		if f.obsolete[args[1]] {
			return "x:\n  Installed: " + c + "\n  Candidate: " + c + "\n  Version table:\n *** " + c + " 100\n        100 /var/lib/dpkg/status\n", nil
		}
		return "x:\n  Installed: 1\n  Candidate: " + c + "\n", nil
	case strings.HasSuffix(name, "apt-cache") && args[0] == "rdepends":
		pkg := args[len(args)-1]
		return pkg + "\nReverse Depends:\n" + f.rdeps[pkg], nil
	case strings.HasSuffix(name, "apt-cache") && args[0] == "show":
		if s, ok := f.source[args[2]]; ok {
			return "Package: x\nSource: x (" + s + ")\nVersion: y\n", nil
		}
		return "Package: x\nVersion: y\n", nil
	case strings.HasSuffix(name, "dpkg"):
		if _, err := exec.LookPath("dpkg"); err == nil {
			return "", exec.Command("dpkg", args...).Run()
		}
		return "", errors.New("no dpkg")
	case strings.HasSuffix(name, "apt-get"):
		if args[0] == "-s" && args[1] == "remove" {
			return f.removeSim, nil
		}
		if args[0] == "-s" {
			return "Inst openssl [3.0.1-1] (3.0.2-1 Debian-Security)\n", nil
		}
		if args[0] == "install" {
			f.done = f.installOK
			if !f.installOK {
				return "", errors.New("exit 100")
			}
		}
		return "", nil
	}
	return "", errors.New("unexpected: " + name)
}

func needDpkg(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg not available")
	}
}

func item(pkg, fixed string) transport.PatchItem {
	return transport.PatchItem{FindingID: "f", AdvisoryID: "CVE-2024-0001", Package: pkg, FixedVersion: fixed}
}

func TestPlanUpgradeWhenCandidateHasFix(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{"openssl": "3.0.1-1\t3.0.1-1"},
		policy:    map[string]string{"openssl": "3.0.2-1"},
	}
	plan, err := (&Patcher{Run: r}).Plan(context.Background(), []transport.PatchItem{item("openssl", "3.0.2-1")})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Upgrades()) != 1 || plan.Items[0].Candidate != "3.0.2-1" {
		t.Fatalf("plan: %+v", plan)
	}
	if len(plan.Changes) != 1 {
		t.Fatalf("changes: %v", plan.Changes)
	}
}

func TestPlanSkips(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{
			"fixedpkg": "2.0-1\t2.0-1",
			"oldpkg":   "1.0-1\t1.0-1",
			"nofix":    "1.0-1\t1.0-1",
		},
		policy: map[string]string{"fixedpkg": "2.0-1", "oldpkg": "1.0-1", "nofix": "1.1-1"},
	}
	plan, err := (&Patcher{Run: r}).Plan(context.Background(), []transport.PatchItem{
		item("fixedpkg", "2.0-1"),    // already fixed
		item("oldpkg", "1.5-1"),      // apt has nothing newer than installed
		item("nofix", "1.5-1"),       // candidate exists but is still too old
		item("gone", "1.0"),          // not installed
		item("linux-image-6.1", "9"), // kernel: never automatic
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Upgrades()) != 0 {
		t.Fatalf("expected no upgrades: %+v", plan.Items)
	}
	for _, c := range r.calls {
		if c[0] == aptGet && c[1] == "install" {
			t.Fatal("must not install anything")
		}
	}
}

func TestPlanIgnoresUnsafeNames(t *testing.T) {
	r := &fakeRunner{}
	plan, err := (&Patcher{Run: r}).Plan(context.Background(), []transport.PatchItem{
		item("--allow-unauthenticated", "1"),
		item("bash; rm -rf /", "1"),
		item("Openssl", "1"),
		{Package: "ok", FixedVersion: "1 --force-yes"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Items) != 0 || len(r.calls) != 0 {
		t.Fatalf("unsafe input reached a command: %+v %v", plan.Items, r.calls)
	}
}

func TestApplyUpgradesAndVerifies(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{"openssl": "3.0.1-1\t3.0.1-1"},
		policy:    map[string]string{"openssl": "3.0.2-1"},
		installOK: true,
		afterSrc:  map[string]string{"openssl": "3.0.2-1"},
	}
	results, _, err := (&Patcher{Run: r}).Apply(context.Background(), []transport.PatchItem{item("openssl", "3.0.2-1")})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].Fixed {
		t.Fatalf("results: %+v", results)
	}
	var install []string
	for _, c := range r.calls {
		if c[0] == aptGet && c[1] == "install" {
			install = c
		}
	}
	got := strings.Join(install, " ")
	if !strings.Contains(got, "--only-upgrade") || !strings.Contains(got, "--no-remove") || !strings.HasSuffix(got, "-- openssl") {
		t.Fatalf("install command: %s", got)
	}
}

func TestApplyReportsFailure(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{"openssl": "3.0.1-1\t3.0.1-1"},
		policy:    map[string]string{"openssl": "3.0.2-1"},
		installOK: false,
	}
	results, _, err := (&Patcher{Run: r}).Apply(context.Background(), []transport.PatchItem{item("openssl", "3.0.2-1")})
	if err == nil {
		t.Fatal("expected an error")
	}
	if len(results) != 1 || results[0].Fixed {
		t.Fatalf("a failed install must not be reported fixed: %+v", results)
	}
}

func TestSourceVersion(t *testing.T) {
	if got := sourceVersion("Package: a\nSource: glibc (2.36-9)\n", "2.36-9+b1"); got != "2.36-9" {
		t.Fatal(got)
	}
	if got := sourceVersion("Package: a\nVersion: 1\n", "1"); got != "1" {
		t.Fatal(got)
	}
}

func kinds(plan Plan) map[string]Kind {
	out := map[string]Kind{}
	for _, it := range plan.Items {
		out[it.Package] = it.Kind
	}
	return out
}

func TestPlanSaysWhatToDo(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{
			"libavcodec59":                       "7:5.1.8-0+deb12u1\t7:5.1.8-0+deb12u1",
			"libwebkit2gtk-4.0-37":               "2.50.6-1~deb12u1\t2.50.6-1~deb12u1",
			"libjavascriptcoregtk-4.0-18":        "2.50.6-1~deb12u1\t2.50.6-1~deb12u1",
			"linux-headers-6.12.118+deb13-amd64": "6.12.118-1\t6.12.118-1",
			"linux-image-6.12.122+deb13-amd64":   "6.12.122-1\t6.12.122-1",
			"libmariadb3":                        "1:11.8.9-1\t1:11.8.9-1",
		},
		policy: map[string]string{
			"libavcodec59":                       "7:5.1.8-0+deb12u1",
			"libwebkit2gtk-4.0-37":               "2.50.6-1~deb12u1",
			"libjavascriptcoregtk-4.0-18":        "2.50.6-1~deb12u1",
			"linux-headers-6.12.118+deb13-amd64": "6.12.118-1",
			"linux-image-6.12.122+deb13-amd64":   "6.12.122-1",
			"libmariadb3":                        "1:11.8.9-1",
		},
		obsolete: map[string]bool{
			"libavcodec59": true, "libwebkit2gtk-4.0-37": true, "libjavascriptcoregtk-4.0-18": true,
			"linux-headers-6.12.118+deb13-amd64": true, "linux-image-6.12.122+deb13-amd64": true,
		},
		security: true,
		rdeps: map[string]string{
			"libavcodec59":                "  |firefox-esr\n",
			"libwebkit2gtk-4.0-37":        "  tinyrdm\n",
			"libjavascriptcoregtk-4.0-18": "  libwebkit2gtk-4.0-37\n", // needed by tinyrdm only through the other leftover
		},
		removeSim: "Remv libavcodec59 [7:5.1.8-0+deb12u1]\nRemv linux-headers-6.12.118+deb13-amd64 [6.12.118-1]\n",
	}
	p := &Patcher{Run: r, KernelRelease: func() string { return "6.12.122+deb13-amd64" }}
	plan, err := p.Plan(context.Background(), []transport.PatchItem{
		item("libavcodec59", "7:7.1.6-0+deb13u1"),
		item("libwebkit2gtk-4.0-37", "2.54.3-1~deb13u1"),
		item("libjavascriptcoregtk-4.0-18", "2.54.3-1~deb13u1"),
		item("linux-headers-6.12.118+deb13-amd64", "6.12.122-1"),
		item("linux-image-6.12.122+deb13-amd64", "6.12.123-1"),
		item("libmariadb3", "1:11.8.10-1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Kind{
		"libavcodec59":                       KindLeftover,
		"libwebkit2gtk-4.0-37":               KindLeftover,
		"libjavascriptcoregtk-4.0-18":        KindLeftover,
		"linux-headers-6.12.118+deb13-amd64": KindOldKernel,
		"linux-image-6.12.122+deb13-amd64":   KindKernel, // the running one: never "remove"
		"libmariadb3":                        KindNotYet,
	}
	got := kinds(plan)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	for _, it := range plan.Items {
		switch it.Package {
		case "libavcodec59": // only an alternative dependency: free to remove
			if len(it.UsedBy) != 0 {
				t.Errorf("libavcodec59 used by %v", it.UsedBy)
			}
		case "libwebkit2gtk-4.0-37", "libjavascriptcoregtk-4.0-18": // the other leftover is left out
			if strings.Join(it.UsedBy, ",") != "tinyrdm" {
				t.Errorf("%s used by %v", it.Package, it.UsedBy)
			}
		}
	}
	if len(plan.RemoveAlso) != 0 {
		t.Errorf("remove also: %v", plan.RemoveAlso)
	}
	for _, c := range r.calls {
		if c[0] == aptGet && (c[1] == "install" || c[1] == "remove") {
			t.Fatalf("the plan must change nothing: %v", c)
		}
	}
}

func TestPlanWithoutSecuritySource(t *testing.T) {
	needDpkg(t)
	r := &fakeRunner{
		installed: map[string]string{"nofix": "1.0-1\t1.0-1"},
		policy:    map[string]string{"nofix": "1.1-1"},
	}
	plan, err := (&Patcher{Run: r}).Plan(context.Background(), []transport.PatchItem{item("nofix", "1.5-1")})
	if err != nil {
		t.Fatal(err)
	}
	if k := kinds(plan)["nofix"]; k != KindNoSecurity {
		t.Fatalf("got %q", k)
	}
}

func TestOfferedBySource(t *testing.T) {
	if offeredBySource("x:\n  Installed: 1\n  Candidate: 1\n  Version table:\n *** 1 100\n        100 /var/lib/dpkg/status\n") {
		t.Error("only the status file: not offered")
	}
	if !offeredBySource("x:\n  Version table:\n *** 1 500\n        500 http://deb.debian.org/debian trixie/main amd64 Packages\n        100 /var/lib/dpkg/status\n") {
		t.Error("a source offers it")
	}
	if !offeredBySource("x:\n  Installed: 1\n") {
		t.Error("no version table: cannot tell, so offered")
	}
}

func TestOfRunningKernel(t *testing.T) {
	for _, c := range []struct {
		pkg, kernel string
		want        bool
	}{
		{"linux-headers-6.12.118+deb13-amd64", "6.12.122+deb13-amd64", false},
		{"linux-kbuild-6.12.122+deb13", "6.12.122+deb13-amd64", true},
		{"linux-headers-6.12.122+deb13-common", "6.12.122+deb13-amd64", true},
		{"linux-modules-6.8.0-45-generic", "6.8.0-45-generic", true},
		{"linux-modules-6.8.0-451-generic", "6.8.0-45-generic", false},
		{"linux-headers-6.8.0-44", "6.8.0-45-generic", false},
		{"linux-headers-6.8.0-44", "", true}, // unknown kernel: never called old
	} {
		if got := ofRunningKernel(c.pkg, c.kernel); got != c.want {
			t.Errorf("%s on %s: got %v", c.pkg, c.kernel, got)
		}
	}
}
