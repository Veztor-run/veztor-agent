// Package version holds the agent version, overridable at build time:
//
//	go build -ldflags "-X github.com/Veztor-run/veztor-agent/internal/version.Version=1.2.3"
package version

var Version = "0.1.0"
