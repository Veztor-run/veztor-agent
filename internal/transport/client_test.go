package transport

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Veztor-run/veztor-agent/internal/inventory"
)

// This vector is also asserted in the server's test suite (web/tests/signing.test.ts). If either
// side changes the signed format, both tests fail.
func TestCanonicalStringVector(t *testing.T) {
	got := CanonicalString("post", "/api/agent/v1/heartbeat", "1700000000", []byte("{}"))
	want := "POST\n/api/agent/v1/heartbeat\n1700000000\n44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	if got != want {
		t.Fatalf("canonical string mismatch:\n got %q\nwant %q", got, want)
	}
}

func newTestClient(t *testing.T, url string) (*Client, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	c := New(url, "test")
	c.AgentKey, c.Secret = priv, "rsc_agent_secret"
	c.BaseDelay = time.Millisecond
	return c, pub
}

func TestSignedRequestIsVerifiable(t *testing.T) {
	var gotPath, gotAuth string
	var verified bool
	var pub ed25519.PublicKey
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotPath, gotAuth = r.URL.Path, r.Header.Get("Authorization")
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Veztor-Signature"))
		msg := CanonicalString(r.Method, r.URL.Path, r.Header.Get("X-Veztor-Timestamp"), body)
		verified = ed25519.Verify(pub, []byte(msg), sig)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "config": map[string]any{"heartbeat_interval_seconds": 300}})
	}))
	defer srv.Close()
	c, p := newTestClient(t, srv.URL)
	pub = p
	resp, err := c.Heartbeat(context.Background(), Heartbeat{Seq: 1})
	if err != nil || !resp.OK {
		t.Fatalf("heartbeat failed: %v", err)
	}
	if gotPath != "/api/agent/v1/heartbeat" || gotAuth != "Bearer rsc_agent_secret" || !verified {
		t.Fatalf("bad request: path=%q auth=%q verified=%v", gotPath, gotAuth, verified)
	}
}

func TestEnrollIsNotSigned(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("X-Veztor-Signature") != "" {
			t.Error("enrollment must not send credentials")
		}
		_ = json.NewEncoder(w).Encode(EnrollResponse{AgentID: "a1", Secret: "rsc_agent_x", HeartbeatIntervalSeconds: 300})
	}))
	defer srv.Close()
	c := New(srv.URL, "test")
	resp, err := c.Enroll(context.Background(), EnrollRequest{Token: "t", PublicKey: "k"})
	if err != nil || resp.AgentID != "a1" {
		t.Fatalf("enroll: %v %+v", err, resp)
	}
}

func TestRetriesTransientFailuresThenSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&calls, 1) < 3 {
			http.Error(w, `{"error":"busy"}`, http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	c, _ := newTestClient(t, srv.URL)
	if _, err := c.Heartbeat(context.Background(), Heartbeat{Seq: 1}); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("calls = %d, want 3", calls)
	}
}

func TestDoesNotRetryAuthOrClientErrors(t *testing.T) {
	for status, want := range map[int]error{401: ErrUnauthorized, 409: ErrReplay} {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			http.Error(w, `{"error":"x"}`, status)
		}))
		c, _ := newTestClient(t, srv.URL)
		_, err := c.Heartbeat(context.Background(), Heartbeat{Seq: 1})
		srv.Close()
		if !errors.Is(err, want) || calls != 1 {
			t.Errorf("status %d: err=%v calls=%d", status, err, calls)
		}
	}
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		http.Error(w, `{"error":"bad"}`, http.StatusBadRequest)
	}))
	defer srv.Close()
	c, _ := newTestClient(t, srv.URL)
	if _, err := c.Heartbeat(context.Background(), Heartbeat{Seq: 1}); err == nil || calls != 1 {
		t.Errorf("400 should fail once, err=%v calls=%d", err, calls)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var otherHit int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&otherHit, 1)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, _ := newTestClient(t, srv.URL)
	c.Retries = 0
	if _, err := c.Heartbeat(context.Background(), Heartbeat{Seq: 1}); err == nil {
		t.Fatal("expected an error for a redirect response")
	}
	if otherHit != 0 {
		t.Fatal("client followed a redirect and would have leaked the Authorization header")
	}
}

func TestOfflineFailsAfterRetries(t *testing.T) {
	c, _ := newTestClient(t, "http://127.0.0.1:1") // nothing listens here
	c.Retries = 2
	start := time.Now()
	if _, err := c.Heartbeat(context.Background(), Heartbeat{Seq: 1}); err == nil {
		t.Fatal("expected a connection error")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("retries took too long")
	}
}

func TestUploadInventoryIsGzippedAndSignedOverCompressedBytes(t *testing.T) {
	var pub ed25519.PublicKey
	var gotAsset map[string]any
	var verified bool
	var encoding string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		encoding = r.Header.Get("Content-Encoding")
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Veztor-Signature"))
		verified = ed25519.Verify(pub, []byte(CanonicalString(r.Method, r.URL.Path, r.Header.Get("X-Veztor-Timestamp"), raw)), sig)
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Errorf("body is not gzip: %v", err)
			return
		}
		plain, _ := io.ReadAll(zr)
		var m struct {
			CollectedAt string         `json:"collected_at"`
			Asset       map[string]any `json:"asset"`
		}
		_ = json.Unmarshal(plain, &m)
		gotAsset = m.Asset
		_ = json.NewEncoder(w).Encode(UploadResult{Status: "stored", Added: 1, Components: 1})
	}))
	defer srv.Close()
	c, p := newTestClient(t, srv.URL)
	pub = p
	a := &inventory.Asset{Kind: "host", StableKey: inventory.HostKey("m"), DisplayName: "h", Attrs: map[string]string{"os": "x"},
		Components: []inventory.Component{{Ecosystem: "deb", Name: "a", Version: "1"}}}
	a.Finalize()
	res, err := c.UploadInventory(context.Background(), time.Now(), a)
	if err != nil || res.Status != "stored" {
		t.Fatalf("upload: %v %+v", err, res)
	}
	if encoding != "gzip" || !verified {
		t.Fatalf("encoding=%q verified=%v", encoding, verified)
	}
	if gotAsset["stable_key"] != a.StableKey || gotAsset["content_hash"] != a.ContentHash {
		t.Fatalf("asset not transmitted intact: %+v", gotAsset)
	}
}

func TestHeartbeatSendsInventoryArrayNeverNullAndParsesNeed(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_, _ = w.Write([]byte(`{"ok":true,"need_inventory":["host:abc"]}`))
	}))
	defer srv.Close()
	c, _ := newTestClient(t, srv.URL)
	resp, err := c.Heartbeat(context.Background(), Heartbeat{Seq: 1}) // Inventory left nil on purpose
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"inventory", "errors", "collectors"} {
		arr, ok := body[field].([]any)
		if !ok || len(arr) != 0 {
			t.Fatalf("%s must serialise as [] not null, got %#v", field, body[field])
		}
	}
	if len(resp.NeedInventory) != 1 || resp.NeedInventory[0] != "host:abc" {
		t.Fatalf("need_inventory not parsed: %+v", resp)
	}
}
