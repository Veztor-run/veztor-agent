# The release workflow runs `make dist`, so a local `make dist VERSION=x.y.z` on the tagged commit, with the Go
# version from go.mod, gives byte-identical files (see "Check a release against the source" in the README).

VERSION ?= dev
PKG     := github.com/Veztor-run/veztor-agent
# -trimpath and -buildvcs=false keep the build directory and the git state out of the binary, so the result depends
# only on the source, the Go version and VERSION.
GOFLAGS_RELEASE := -trimpath -buildvcs=false
LDFLAGS := -s -w -X $(PKG)/internal/version.Version=$(VERSION)
# Static binaries. Only for builds: the race detector in `make test` needs cgo.
GOBUILD := CGO_ENABLED=0 go build $(GOFLAGS_RELEASE) -ldflags "$(LDFLAGS)"

.PHONY: build test lint dist clean

build:
	$(GOBUILD) -o veztor-agent ./cmd/veztor-agent

test:
	go test -race -count=1 ./...

lint:
	test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	go vet ./...

dist:
	rm -rf dist && mkdir dist
	for arch in amd64 arm64; do \
	  GOOS=linux GOARCH=$$arch $(GOBUILD) \
	    -o dist/veztor-agent_linux_$$arch ./cmd/veztor-agent || exit 1; \
	done
	cp packaging/veztor-agent.service dist/
	cd dist && sha256sum veztor-agent_linux_amd64 veztor-agent_linux_arm64 veztor-agent.service > SHA256SUMS

clean:
	rm -rf dist veztor-agent
