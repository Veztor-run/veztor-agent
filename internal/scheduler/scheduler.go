// Package scheduler runs the heartbeat loop.
package scheduler

import (
	"context"
	"errors"
	"log/slog"
	"math/rand"
	"time"

	"github.com/Veztor-run/veztor-agent/internal/collector"
	"github.com/Veztor-run/veztor-agent/internal/config"
	"github.com/Veztor-run/veztor-agent/internal/identity"
	"github.com/Veztor-run/veztor-agent/internal/inventory"
	"github.com/Veztor-run/veztor-agent/internal/transport"
)

const (
	minInterval     = 60 * time.Second
	maxInterval     = time.Hour
	defaultInterval = 5 * time.Minute
)

// ErrStopped is returned when the server rejects our credentials; the process should exit
// without restarting.
var ErrStopped = transport.ErrUnauthorized

type Agent struct {
	Cfg      config.Config
	State    *identity.State
	Client   *transport.Client
	Version  string
	Log      *slog.Logger
	interval time.Duration
	lastSent map[string]string // collector+code -> message, to report each problem once, not every beat
}

func clampInterval(sec int) time.Duration {
	d := time.Duration(sec) * time.Second
	if d <= 0 {
		return defaultInterval
	}
	return min(max(d, minInterval), maxInterval)
}

// Beat performs one heartbeat: probe collectors, report, then apply the server's response.
func (a *Agent) Beat(ctx context.Context) error {
	if a.lastSent == nil {
		a.lastSent = map[string]string{}
	}
	cfg := a.Cfg
	cfg.Scan.ContainerNames = a.State.ContainerNames
	col := collector.Collect(ctx, cfg)
	hb, current := NewHeartbeat(a.Cfg, a.Version, col, a.lastSent)

	send := func() (*transport.HeartbeatResponse, error) {
		a.State.Seq++
		hb.Seq = a.State.Seq
		return a.Client.Heartbeat(ctx, hb)
	}
	resp, err := send()
	if errors.Is(err, transport.ErrReplay) {
		// Our counter is behind the server's (e.g. state restored from backup). Jump ahead.
		a.State.Seq = max(a.State.Seq, time.Now().UnixMilli())
		resp, err = send()
	}
	if err != nil {
		a.State.Seq-- // not accepted; reuse the number
		return err
	}
	a.lastSent = current
	// Used from the next collection on: this one was made with the previous answer.
	a.State.ContainerNames = resp.Config.ContainerNames
	if err := identity.Save(a.Cfg.StateDir, a.State); err != nil {
		a.Log.Warn("could not persist heartbeat counter", "error", err)
	}
	a.interval = clampInterval(resp.Config.HeartbeatIntervalSeconds)

	if resp.RotateCredentials {
		if err := a.rotate(ctx); err != nil {
			a.Log.Warn("credential rotation failed; will retry on the next heartbeat", "error", err)
		}
	}
	return a.upload(ctx, col, resp.NeedInventory)
}

// NewHeartbeat turns one collection into the heartbeat to send (Seq is left for the caller). Problems
// already reported with the same message (in alreadySent) are left out; it returns the full set to
// remember for next time.
func NewHeartbeat(cfg config.Config, version string, col collector.Collection, alreadySent map[string]string) (transport.Heartbeat, map[string]string) {
	statuses := make([]transport.CollectorStatus, 0, len(col.Results))
	var newErrors []transport.ReportedError
	current := map[string]string{}
	for _, r := range col.Results {
		statuses = append(statuses, r.Status)
		if r.Error != nil {
			key := r.Error.Collector + "/" + r.Error.Code
			current[key] = r.Error.Message
			if alreadySent[key] != r.Error.Message {
				newErrors = append(newErrors, *r.Error)
			}
		}
	}
	return transport.Heartbeat{
		AgentVersion: version, Hostname: cfg.Name, OS: collector.OSName(),
		Collectors: statuses, Errors: newErrors, Inventory: col.Refs, IncompleteKinds: col.IncompleteKinds,
	}, current
}

// upload sends only the asset snapshots the server asked for (it already has the rest, by hash).
// A failed upload does not fail the beat: the server will ask again next time, because it still
// lacks the content. Only a credential rejection is fatal.
func (a *Agent) upload(ctx context.Context, col collector.Collection, need []string) error {
	byKey := make(map[string]*inventory.Asset, len(col.Assets))
	for _, as := range col.Assets {
		byKey[as.StableKey] = as
	}
	for _, key := range need {
		as := byKey[key]
		if as == nil {
			continue // not something we collected this round
		}
		res, err := a.Client.UploadInventory(ctx, col.CollectedAt, as)
		switch {
		case err == nil:
			a.Log.Info("inventory uploaded", "asset", as.DisplayName, "kind", as.Kind, "status", res.Status,
				"components", res.Components, "added", res.Added, "removed", res.Removed)
		case errors.Is(err, transport.ErrUnauthorized):
			return err
		case errors.Is(err, transport.ErrReplay):
			a.Log.Info("server already has newer inventory; skipping", "asset", as.DisplayName)
		case errors.Is(err, context.Canceled):
			return err
		default:
			a.Log.Warn("inventory upload failed; will retry on the next heartbeat", "asset", as.DisplayName, "error", err)
		}
	}
	return nil
}

// rotate requests a new secret and persists it BEFORE switching to it, so a crash in between
// cannot leave the agent without a working credential (the old one stays valid for a grace period).
func (a *Agent) rotate(ctx context.Context) error {
	secret, err := a.Client.RotateCredentials(ctx)
	if err != nil {
		return err
	}
	a.State.Secret = secret
	if err := identity.Save(a.Cfg.StateDir, a.State); err != nil {
		return err
	}
	a.Client.Secret = secret
	a.Log.Info("credentials rotated")
	return nil
}

// Run loops until ctx is cancelled or the server revokes this agent.
func (a *Agent) Run(ctx context.Context) error {
	a.interval = defaultInterval
	failures := 0
	for {
		err := a.Beat(ctx)
		wait := a.interval
		switch {
		case err == nil:
			failures = 0
			a.Log.Info("heartbeat ok", "next_in", wait.String())
		case errors.Is(err, ErrStopped):
			return err
		case errors.Is(err, context.Canceled):
			return nil
		default:
			failures++
			// Offline or server trouble: back off, but keep trying.
			wait = min(time.Duration(1<<min(failures, 6))*10*time.Second, wait)
			a.Log.Warn("heartbeat failed", "error", err, "retry_in", wait.String())
		}
		jitter := time.Duration(rand.Int63n(int64(wait)/10 + 1))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait + jitter):
		}
	}
}
