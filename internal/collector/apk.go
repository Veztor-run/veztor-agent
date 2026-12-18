package collector

import (
	"bufio"
	"io"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// ParseApkInstalled reads Alpine's installed-package database (/lib/apk/db/installed): blocks of "X:value" lines,
// one block per package, separated by a blank line. Only four fields are used: P (name), V (version), A
// (architecture) and o (origin, the source package that security advisories are keyed by).
//
// Every block in this file is an installed package: unlike dpkg there is no status to check.
func ParseApkInstalled(r io.Reader) ([]inventory.Component, error) {
	var out []inventory.Component
	var name, version, arch, origin string
	flush := func() {
		if name != "" && version != "" {
			src := origin
			if src == "" {
				src = name
			}
			out = append(out, inventory.Component{
				Ecosystem: inventory.EcoApk, Name: name, Version: version, Arch: arch, SourceName: src, SourceVersion: version,
			})
		}
		name, version, arch, origin = "", "", "", ""
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			flush()
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			continue
		}
		switch line[0] {
		case 'P':
			name = line[2:]
		case 'V':
			version = line[2:]
		case 'A':
			arch = line[2:]
		case 'o':
			origin = line[2:]
		}
	}
	flush()
	return out, sc.Err()
}
