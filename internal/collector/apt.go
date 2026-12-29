package collector

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// Overridable in tests.
var (
	aptListsDir       = "/var/lib/apt/lists"
	kernelReleasePath = "/proc/sys/kernel/osrelease"
)

// maxListBytes bounds how much of one apt package list is read. Debian's main list is about 60 MB.
const maxListBytes = 512 << 20

// markObsolete marks the deb packages that none of apt's downloaded package lists offer any more
// (apt calls them "obsolete"): usually left behind by an upgrade to a newer release, or an old
// kernel. No update will ever reach them, so the fix is removing them. It reads only the
// "Package:" lines of /var/lib/apt/lists/*_Packages and runs no program.
//
// When it cannot tell, it marks nothing: no lists (common in images), a list it cannot read or
// decompress, or a result where most installed packages look obsolete (the lists are incomplete,
// for example only third-party sources are left). Unknown is never reported as obsolete.
func markObsolete(comps []inventory.Component) {
	installed := map[string]bool{}
	for _, c := range comps {
		if c.Ecosystem == inventory.EcoDeb {
			installed[c.Name] = false
		}
	}
	if len(installed) == 0 {
		return
	}
	paths, err := filepath.Glob(filepath.Join(aptListsDir, "*_Packages*"))
	if err != nil || len(paths) == 0 {
		return
	}
	read := 0
	for _, p := range paths {
		base := filepath.Base(p)
		if !strings.HasSuffix(base, "_Packages") && !strings.HasSuffix(base, "_Packages.gz") {
			for _, ext := range []string{".lz4", ".xz", ".zst", ".bz2", ".lzma"} {
				if strings.HasSuffix(base, "_Packages"+ext) {
					return // compressed in a format the agent does not read: cannot tell
				}
			}
			continue // not a package list (for example an index of differences)
		}
		if err := scanPackageNames(p, installed); err != nil {
			return
		}
		read++
	}
	if read == 0 {
		return
	}
	missing := 0
	for _, offered := range installed {
		if !offered {
			missing++
		}
	}
	if missing*2 > len(installed) {
		return
	}
	for i := range comps {
		if comps[i].Ecosystem == inventory.EcoDeb && !installed[comps[i].Name] {
			comps[i].Obsolete = true
		}
	}
}

var packageLine = []byte("Package:")

// scanPackageNames sets seen[name] = true for every installed name a package list offers.
func scanPackageNames(path string, seen map[string]bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return os.ErrInvalid // apt writes regular files; anything else is not read
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = io.LimitReader(f, maxListBytes)
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = io.LimitReader(gz, maxListBytes)
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.HasPrefix(line, packageLine) {
			continue
		}
		name := string(bytes.TrimSpace(line[len(packageLine):]))
		if _, ok := seen[name]; ok {
			seen[name] = true
		}
	}
	return sc.Err()
}

var kernelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,127}$`)

// kernelRelease is the running kernel, for example "6.12.122+deb13-amd64". It tells a package of
// the kernel the machine runs apart from one of an old kernel. Empty when unreadable.
func kernelRelease() string {
	b, err := os.ReadFile(kernelReleasePath)
	if err != nil {
		return ""
	}
	k := strings.TrimSpace(string(b))
	if !kernelRe.MatchString(k) {
		return ""
	}
	return k
}
