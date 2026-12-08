// Package limits applies resource caps so the agent stays lightweight on small servers.
package limits

import (
	"runtime"
	"runtime/debug"
)

// Apply restricts the agent to one OS thread of Go scheduling and a soft memory ceiling.
// Systemd units add hard limits (MemoryMax, CPUQuota) on top of this.
func Apply() {
	runtime.GOMAXPROCS(1)
	debug.SetMemoryLimit(64 << 20)
}
