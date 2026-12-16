// Package transport talks to the SaaS: outbound HTTPS only, every request after enrollment
// signed with the agent's Ed25519 key.
package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

const (
	maxResponseBytes = 1 << 20
	userAgentPrefix  = "veztor-agent/"
)

var (
	// ErrUnauthorized means the server rejected our credentials (revoked, rotated away, or
	// invalid). The agent must stop rather than retry.
	ErrUnauthorized = errors.New("server rejected credentials (agent revoked or credentials invalid)")
	// ErrReplay means the server already has a heartbeat sequence >= ours.
	ErrReplay = errors.New("server reports a stale heartbeat sequence")
)

// CanonicalString is the exact text that is signed. It must match the server byte for byte.
func CanonicalString(method, path, timestamp string, body []byte) string {
	sum := sha256.Sum256(body)
	return strings.ToUpper(method) + "\n" + path + "\n" + timestamp + "\n" + hex.EncodeToString(sum[:])
}

type Client struct {
	BaseURL   string
	Version   string
	HTTP      *http.Client
	AgentKey  ed25519.PrivateKey
	Secret    string
	Retries   int
	BaseDelay time.Duration
}

// NewHTTPClient returns a client with sane timeouts, TLS 1.2+, and redirects disabled so the
// Authorization header can never be forwarded to another host.
func NewHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			DialContext:         (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			MaxIdleConns:        2,
			IdleConnTimeout:     30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func New(baseURL, version string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Version: version, HTTP: NewHTTPClient(), Retries: 4, BaseDelay: 2 * time.Second}
}

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("server returned %d: %s", e.Status, e.Msg) }

func (c *Client) send(ctx context.Context, method, path string, body []byte, sign bool, headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgentPrefix+c.Version)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if sign {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		sig := ed25519.Sign(c.AgentKey, []byte(CanonicalString(method, req.URL.Path, ts, body)))
		req.Header.Set("Authorization", "Bearer "+c.Secret)
		req.Header.Set("X-Veztor-Timestamp", ts)
		req.Header.Set("X-Veztor-Signature", base64.StdEncoding.EncodeToString(sig))
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return data, nil
	}
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(data, &e)
	return nil, &apiError{Status: resp.StatusCode, Msg: e.Error}
}

func retryable(err error) bool {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status == 429 || ae.Status >= 500
	}
	// Network-level failures (offline, DNS, timeouts) are retried; context cancellation is not.
	return !errors.Is(err, context.Canceled)
}

// do sends a request, retrying transient failures with exponential backoff and jitter.
func (c *Client) do(ctx context.Context, method, path string, body []byte, sign bool, headers map[string]string) ([]byte, error) {
	delay := c.BaseDelay
	var lastErr error
	for attempt := 0; attempt <= c.Retries; attempt++ {
		data, err := c.send(ctx, method, path, body, sign, headers)
		if err == nil {
			return data, nil
		}
		lastErr = err
		var ae *apiError
		if errors.As(err, &ae) {
			switch ae.Status {
			case 401:
				return nil, ErrUnauthorized
			case 409:
				return nil, ErrReplay
			}
		}
		if !retryable(err) || attempt == c.Retries {
			break
		}
		sleep := delay + time.Duration(rand.Int63n(int64(delay/2)+1))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(sleep):
		}
		delay *= 2
	}
	return nil, lastErr
}

type EnrollRequest struct {
	Token        string `json:"token"`
	PublicKey    string `json:"public_key"`
	Hostname     string `json:"hostname"` // the name from agent.yaml, not the machine's hostname
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version"`
}

type EnrollResponse struct {
	AgentID                  string `json:"agent_id"`
	Secret                   string `json:"secret"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
}

func (c *Client) Enroll(ctx context.Context, r EnrollRequest) (*EnrollResponse, error) {
	body, _ := json.Marshal(r)
	c.Retries = 1 // enrollment is interactive; fail fast
	data, err := c.do(ctx, http.MethodPost, "/api/agent/v1/enroll", body, false, nil)
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return nil, errors.New("enrollment token is invalid, expired, or already used")
		}
		return nil, err
	}
	var out EnrollResponse
	if err := json.Unmarshal(data, &out); err != nil || out.AgentID == "" || out.Secret == "" {
		return nil, errors.New("unexpected enrollment response")
	}
	return &out, nil
}

type CollectorStatus struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warning | disabled | error
	Detail string `json:"detail"`
}

type ReportedError struct {
	Collector string `json:"collector"`
	Code      string `json:"code"`
	Message   string `json:"message"`
}

// InventoryRef tells the server which assets this agent currently sees. A nil ContentHash means
// collection failed this round (the server must keep, not remove, what it has).
type InventoryRef struct {
	Kind        string  `json:"kind"`
	StableKey   string  `json:"stable_key"`
	ContentHash *string `json:"content_hash"`
}

type Heartbeat struct {
	Seq          int64             `json:"seq"`
	AgentVersion string            `json:"agent_version"`
	Hostname     string            `json:"hostname"` // the name from agent.yaml, not the machine's hostname
	OS           string            `json:"os"`
	Collectors   []CollectorStatus `json:"collectors"`
	Errors       []ReportedError   `json:"errors"`
	Inventory    []InventoryRef    `json:"inventory"` // always present (possibly empty), never null
	// IncompleteKinds names asset kinds whose list could not be fully collected this round (for
	// example Docker was unreachable); the server keeps what it has of those kinds.
	IncompleteKinds []string `json:"incomplete_kinds,omitempty"`
}

type HeartbeatResponse struct {
	OK     bool `json:"ok"`
	Config struct {
		HeartbeatIntervalSeconds int `json:"heartbeat_interval_seconds"`
		// Absent from older servers, which therefore never receive container names.
		ContainerNames bool `json:"container_names"`
	} `json:"config"`
	RotateCredentials bool `json:"rotate_credentials"`
	// NeedInventory lists the asset keys whose snapshot the server wants (data, not a command).
	NeedInventory []string `json:"need_inventory"`
}

// HeartbeatBody is the exact JSON a heartbeat sends. `veztor-agent preview` prints it too.
func HeartbeatBody(h Heartbeat) []byte {
	// The server expects arrays; a nil slice would serialise as null.
	if h.Inventory == nil {
		h.Inventory = []InventoryRef{}
	}
	if h.Errors == nil {
		h.Errors = []ReportedError{}
	}
	if h.Collectors == nil {
		h.Collectors = []CollectorStatus{}
	}
	body, _ := json.Marshal(h)
	return body
}

func (c *Client) Heartbeat(ctx context.Context, h Heartbeat) (*HeartbeatResponse, error) {
	data, err := c.do(ctx, http.MethodPost, "/api/agent/v1/heartbeat", HeartbeatBody(h), true, nil)
	if err != nil {
		return nil, err
	}
	var out HeartbeatResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("unexpected heartbeat response")
	}
	return &out, nil
}

// RotateCredentials asks the server for a replacement secret. The caller must persist it before
// using it; the old secret keeps working for a short grace period.
func (c *Client) RotateCredentials(ctx context.Context) (string, error) {
	data, err := c.do(ctx, http.MethodPost, "/api/agent/v1/credentials/rotate", []byte("{}"), true, nil)
	if err != nil {
		return "", err
	}
	var out struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Secret == "" {
		return "", errors.New("unexpected rotation response")
	}
	return out.Secret, nil
}

// UploadResult is the server's reply to an inventory snapshot.
type UploadResult struct {
	Status     string `json:"status"` // stored | unchanged
	Added      int    `json:"added"`
	Removed    int    `json:"removed"`
	Components int    `json:"components"`
}

// InventoryBody is the exact JSON of one asset snapshot, before compression. `veztor-agent
// preview` prints it too.
func InventoryBody(collectedAt time.Time, a *inventory.Asset) ([]byte, error) {
	return json.Marshal(struct {
		CollectedAt string           `json:"collected_at"`
		Asset       *inventory.Asset `json:"asset"`
	}{collectedAt.UTC().Format(time.RFC3339), a})
}

// UploadInventory sends one full asset snapshot, gzip-compressed. The signature covers the bytes
// as sent (the compressed body). A 409 from the server means it already holds newer data and is
// reported as ErrReplay; callers treat that as "skip".
func (c *Client) UploadInventory(ctx context.Context, collectedAt time.Time, a *inventory.Asset) (*UploadResult, error) {
	payload, err := InventoryBody(collectedAt, a)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(payload); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	data, err := c.do(ctx, http.MethodPost, "/api/agent/v1/inventory", buf.Bytes(), true, map[string]string{"Content-Encoding": "gzip"})
	if err != nil {
		return nil, err
	}
	var out UploadResult
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("unexpected inventory response")
	}
	return &out, nil
}

// PatchItem is one known fix the server reports for this host. It is data: the agent checks each
// item against its own machine and decides locally what, if anything, to do.
type PatchItem struct {
	FindingID              string `json:"finding_id"`
	AdvisoryID             string `json:"advisory_id"`
	Package                string `json:"package"`
	Arch                   string `json:"arch"`
	InstalledVersion       string `json:"installed_version"`
	InstalledSourceVersion string `json:"installed_source_version"`
	FixedVersion           string `json:"fixed_version"`
}

// Patches fetches the fixes known for this host (a signed GET with no body; nothing is sent).
func (c *Client) Patches(ctx context.Context) ([]PatchItem, error) {
	data, err := c.do(ctx, http.MethodGet, "/api/agent/v1/patches", nil, true, nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Items []PatchItem `json:"items"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, errors.New("unexpected patches response")
	}
	return out.Items, nil
}
