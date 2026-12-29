package collector

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

func lists(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		data := []byte(content)
		if strings.HasSuffix(name, ".gz") {
			var b bytes.Buffer
			gz := gzip.NewWriter(&b)
			gz.Write(data)
			gz.Close()
			data = b.Bytes()
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := aptListsDir
	aptListsDir = dir
	t.Cleanup(func() { aptListsDir = old })
}

func debs(names ...string) []inventory.Component {
	out := []inventory.Component{{Ecosystem: inventory.EcoNpm, Name: "left-pad", Version: "1"}}
	for _, n := range names {
		out = append(out, inventory.Component{Ecosystem: inventory.EcoDeb, Name: n, Version: "1"})
	}
	return out
}

func obsoleteOf(comps []inventory.Component) []string {
	var out []string
	for _, c := range comps {
		if c.Obsolete {
			out = append(out, c.Name)
		}
	}
	return out
}

const mainList = "Package: bash\nVersion: 5.2\n\nPackage: openssl\nVersion: 3.5\n\nPackage: libavcodec61\nVersion: 7.1\n"

func TestMarkObsolete(t *testing.T) {
	lists(t, map[string]string{
		"deb.debian.org_debian_dists_trixie_main_binary-amd64_Packages":                           mainList,
		"security.debian.org_debian-security_dists_trixie-security_main_binary-amd64_Packages.gz": "Package: curl\nVersion: 8\n",
		"deb.debian.org_debian_dists_trixie_InRelease":                                            "Package: libavcodec59\n", // not a package list
	})
	comps := debs("bash", "openssl", "curl", "libavcodec59")
	markObsolete(comps)
	if got := strings.Join(obsoleteOf(comps), ","); got != "libavcodec59" {
		t.Fatalf("obsolete: %s", got)
	}
}

func TestMarkObsoleteMarksNothingWhenUnsure(t *testing.T) {
	cases := map[string]map[string]string{
		"no lists":               {},
		"unreadable compression": {"a_Packages": mainList, "b_Packages.lz4": "x"},
		"lists look incomplete":  {"thirdparty_Packages": "Package: bash\n"},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			lists(t, files)
			comps := debs("bash", "openssl", "curl", "zsh", "libavcodec59")
			markObsolete(comps)
			if got := obsoleteOf(comps); len(got) != 0 {
				t.Fatalf("marked %v", got)
			}
		})
	}
}

func TestObsoleteChangesTheHashOnlyWhenSet(t *testing.T) {
	a := &inventory.Asset{Kind: "host", StableKey: "host:x", Components: debs("bash")}
	b := &inventory.Asset{Kind: "host", StableKey: "host:x", Components: debs("bash")}
	a.Finalize()
	b.Components[1].Obsolete = true
	b.Finalize()
	if a.ContentHash == b.ContentHash {
		t.Fatal("an obsolete flag must change the hash, so the server hears about it")
	}
}

func TestKernelRelease(t *testing.T) {
	dir := t.TempDir()
	old := kernelReleasePath
	t.Cleanup(func() { kernelReleasePath = old })
	for content, want := range map[string]string{
		"6.12.122+deb13-amd64\n": "6.12.122+deb13-amd64",
		"6.8.0-45-generic":       "6.8.0-45-generic",
		"bad value; rm -rf /\n":  "",
	} {
		kernelReleasePath = filepath.Join(dir, "osrelease")
		os.WriteFile(kernelReleasePath, []byte(content), 0o644)
		if got := kernelRelease(); got != want {
			t.Errorf("%q: got %q", content, got)
		}
	}
	kernelReleasePath = filepath.Join(dir, "missing")
	if kernelRelease() != "" {
		t.Error("unreadable: empty")
	}
}
