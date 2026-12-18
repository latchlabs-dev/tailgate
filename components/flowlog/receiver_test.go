package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/logtail"
	"tailscale.com/types/logid"
	"tailscale.com/types/netlogtype"
)

func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func fixture(t *testing.T) (config, *receiver) {
	t.Helper()
	key, err := logid.NewPrivateID()
	must(t, err)
	id := identity{"n42", netip.MustParseAddr("100.100.1.1"), netip.MustParsePrefix("100.100.1.0/24")}
	c := config{PrivateID: key, Reporter: id, Interface: "test0", Certificate: filepath.Join(t.TempDir(), "server.pem")}
	h := newReceiver(map[string]identity{digest(key): id}, filepath.Join(t.TempDir(), "events.jsonl"))
	return c, h
}
func withTLS(t *testing.T, c config, h http.Handler) (config, logtail.Config) {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	must(t, os.WriteFile(c.Certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0600))
	c.Endpoint = netip.MustParseAddrPort(s.Listener.Addr().String())
	if !c.valid("observe") {
		t.Fatal("invalid observer")
	}
	u, err := c.uploader()
	must(t, err)
	return c, u
}

func sample(c config) netlogtype.Message {
	now := time.Now().UTC()
	return netlogtype.Message{NodeID: c.Reporter.Node, Start: now, End: now.Add(time.Second),
		VirtualTraffic: []netlogtype.ConnectionCounts{{
			Connection: netlogtype.Connection{Proto: 6, Src: netip.AddrPortFrom(c.Reporter.Local, 51000), Dst: netip.MustParseAddrPort("100.100.1.2:443")},
			Counts:     netlogtype.Counts{TxBytes: 400, RxBytes: 300, TxPackets: 3, RxPackets: 2}}}}
}
func TestNativeUpload(t *testing.T) {
	c, h := fixture(t)
	var compressed atomic.Bool
	c, u := withTLS(t, c, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Encoding") == "zstd" {
			compressed.Store(true)
		}
		h.ServeHTTP(w, r)
	}))
	u.CopyPrivateID, _ = logid.NewPrivateID()
	m := sample(c)
	m.SrcNode.User = "omit@example.com"
	m.VirtualTraffic = slices.Repeat(m.VirtualTraffic, 30)
	n, e := logtail.UploadLogs(context.Background(), u, slices.Values([]logtail.LogEntry[netlogtype.Message]{{Value: m}}))
	if e != nil || n != 1 || !compressed.Load() {
		t.Fatal("native compressed upload failed")
	}
	data, e := os.ReadFile(h.output)
	must(t, e)
	var got netlogtype.Message
	must(t, json.Unmarshal(data, &got))
	if got.NodeID != m.NodeID || !slices.Equal(got.VirtualTraffic, m.VirtualTraffic) || bytes.Contains(data, []byte("omit")) || bytes.Contains(data, []byte(c.PrivateID.String())) {
		t.Fatal("bad output")
	}
}
func TestReceive(t *testing.T) {
	c, h := fixture(t)
	post := func(key string, b []byte, enc, length string, want int) {
		t.Helper()
		req := httptest.NewRequest("POST", path+key, bytes.NewReader(b))
		req.Header.Set("Content-Encoding", enc)
		req.Header.Set("Orig-Content-Length", length)
		req.RemoteAddr = c.Reporter.Local.String() + ":1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("got %d want %d", w.Code, want)
		}
	}
	k := c.PrivateID.String()
	m := sample(c)
	body, e := json.Marshal([]netlogtype.Message{m})
	must(t, e)
	post(strings.Repeat("b", 64), body, "", "", 403)
	post(k, []byte("[null]"), "", "", 400)
	post(k, []byte("[{}]"), "", "", 400)
	post(k, []byte("["+strings.Repeat(`{"text":"logtail started"},`, 256)+`{"text":"logtail started"}]`), "", "", 400)
	post(k, body, "gzip", "", 415)
	post(k, body, "zstd", "999999999", 413)
	post(k, body, "zstd", "1000", 400)
	post(k, make([]byte, maxBatch+1), "", "", 413)
	post(k, []byte(`[{"text":"logtail started"}]`), "", "", 200)
	bad := sample(c)
	bad.NodeID = "wrong"
	batch, _ := json.Marshal([]netlogtype.Message{m, bad})
	post(k, batch, "", "", 400)
	bad = sample(c)
	bad.VirtualTraffic[0].Src = bad.VirtualTraffic[0].Dst
	batch, _ = json.Marshal([]netlogtype.Message{bad})
	post(k, batch, "", "", 400)
	if _, err := os.Stat(h.output); !os.IsNotExist(err) {
		t.Fatal("unexpected write")
	}
	post(k, body, "", "", 200)
	st, e := os.Stat(h.output)
	must(t, e)
	if st.Mode().Perm() != 0600 {
		t.Fatal("insecure output")
	}
	must(t, os.Chmod(h.output, 0644))
	post(k, body, "", "", 503)
}
func TestBinding(t *testing.T) {
	c, h := fixture(t)
	s := config{Certificate: c.Certificate, Output: h.output, TLSKey: "tls.key", Streams: h.streams}
	for _, addr := range []string{"0.0.0.0:1234", "[::]:443", "192.0.2.1:443", "127.0.0.1:0"} {
		s.Endpoint = netip.MustParseAddrPort(addr)
		if s.valid("collect") {
			t.Fatal("accepted unsafe bind")
		}
	}
	s.Endpoint = netip.MustParseAddrPort("127.0.0.1:8443")
	if !s.valid("collect") {
		t.Fatal("rejected loopback")
	}
}

func TestStreamingLogger(t *testing.T) {
	c, h := fixture(t)
	var failed atomic.Bool
	received := make(chan struct{}, 1)
	c, u := withTLS(t, c, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := httptest.NewRecorder()
		h.ServeHTTP(out, r)
		if out.Code != 200 {
			failed.Store(true)
		}
		w.WriteHeader(out.Code)
		select {
		case received <- struct{}{}:
		default:
		}
	}))
	u.IncludeProcID = true
	u.IncludeProcSequence = true
	lg := logtail.NewLogger(u, func(string, ...any) {})
	b, e := json.Marshal(sample(c))
	must(t, e)
	_, e = lg.Write(b)
	must(t, e)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	lg.StartFlush()
	select {
	case <-received:
	case <-ctx.Done():
		failed.Store(true)
	}
	if lg.Shutdown(ctx) != nil || failed.Load() {
		t.Fatal("streaming upload failed")
	}
	data, e := os.ReadFile(h.output)
	must(t, e)
	var m netlogtype.Message
	must(t, json.Unmarshal(data, &m))
	if m.NodeID != c.Reporter.Node || len(m.VirtualTraffic) != 1 {
		t.Fatal("missing streamed flow")
	}
}

func TestRedirectBlocked(t *testing.T) {
	c, _ := fixture(t)
	var reached atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached.Store(true) }))
	defer other.Close()
	c, u := withTLS(t, c, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, 307)
	}))
	n, e := logtail.UploadLogs(context.Background(), u, slices.Values([]logtail.LogEntry[netlogtype.Message]{{Value: sample(c)}}))
	if e == nil || n != 0 || reached.Load() {
		t.Fatal("redirect followed")
	}
}
