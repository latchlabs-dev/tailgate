package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"tailscale.com/tailcfg"
	"time"

	"github.com/klauspost/compress/zstd"
	"tailscale.com/types/logid"
	"tailscale.com/types/netlogtype"
)

const maxBatch = 1 << 20

type receiver struct {
	streams map[string]identity
	output  string
	slots   chan struct{}
	mu      sync.Mutex
}

func newReceiver(streams map[string]identity, output string) *receiver {
	return &receiver{streams: streams, output: output, slots: make(chan struct{}, 4)}
}

// Keep the request target out of diagnostics: logtail transports secrets in the URL.
func (h *receiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" || !strings.HasPrefix(r.URL.Path, path) {
		w.WriteHeader(404)
		return
	}
	key, err := logid.ParsePrivateID(strings.TrimPrefix(r.URL.Path, path))
	id, ok := h.streams[digest(key)]
	remote, addrErr := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || key.IsZero() || !ok || addrErr != nil || (!remote.Addr().IsLoopback() && remote.Addr() != id.Local) {
		w.WriteHeader(403)
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		w.WriteHeader(503)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBatch))
	if err != nil {
		w.WriteHeader(413)
		return
	}
	switch r.Header.Get("Content-Encoding") {
	case "":
	case "zstd":
		n, e := strconv.Atoi(r.Header.Get("Orig-Content-Length"))
		if e != nil || n <= 0 || n > maxBatch {
			w.WriteHeader(413)
			return
		}
		d, e := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxBatch), zstd.WithDecodeAllCapLimit(true))
		if e != nil {
			w.WriteHeader(500)
			return
		}
		body, err = d.DecodeAll(body, make([]byte, 0, n))
		d.Close()
		if err != nil || len(body) != n {
			w.WriteHeader(400)
			return
		}
	default:
		w.WriteHeader(415)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, e := dec.Token()
	if e != nil || tok != json.Delim('[') || !dec.More() {
		w.WriteHeader(400)
		return
	}
	var batch bytes.Buffer
	enc := json.NewEncoder(&batch)
	for i := 0; dec.More(); i++ {
		var m struct {
			NodeID         tailcfg.StableNodeID
			Start, End     time.Time
			Text           string
			VirtualTraffic json.RawMessage
		}
		if i >= 256 || dec.Decode(&m) != nil {
			w.WriteHeader(400)
			return
		}
		if m.NodeID == "" && len(m.VirtualTraffic) == 0 && (m.Text == "logtail started" || strings.TrimSpace(m.Text) == "logger closing down") {
			continue
		}
		if m.NodeID != id.Node || m.Start.IsZero() || m.End.Before(m.Start) || m.End.Sub(m.Start) > time.Minute {
			w.WriteHeader(400)
			return
		}
		if len(m.VirtualTraffic) == 0 {
			continue
		}
		// Decode each flow separately to bound allocations even for an array of nulls.
		flows := json.NewDecoder(bytes.NewReader(m.VirtualTraffic))
		tok, e := flows.Token()
		if e != nil || tok != json.Delim('[') {
			w.WriteHeader(400)
			return
		}
		clean := netlogtype.Message{NodeID: id.Node, Start: m.Start, End: m.End}
		for flows.More() {
			var f netlogtype.ConnectionCounts
			if len(clean.VirtualTraffic) >= 4096 || flows.Decode(&f) != nil || f.Src.Addr() != id.Local || !id.Mesh.Contains(f.Dst.Addr()) || f.Counts.IsZero() {
				w.WriteHeader(400)
				return
			}
			clean.VirtualTraffic = append(clean.VirtualTraffic, f)
		}
		if _, e = flows.Token(); e != nil || len(clean.VirtualTraffic) == 0 {
			w.WriteHeader(400)
			return
		}
		if enc.Encode(clean) != nil {
			w.WriteHeader(400)
			return
		}
	}
	if _, e = dec.Token(); e != nil || dec.Decode(new(json.RawMessage)) != io.EOF {
		w.WriteHeader(400)
		return
	}
	if batch.Len() > 0 && h.store(batch.Bytes()) != nil {
		log.Print("flow storage failed; check output permissions, size and disk")
		w.WriteHeader(503)
		return
	}
	w.WriteHeader(200)
}

// One writer per private directory. Refuse new batches at the limit until rotation.
func (h *receiver) store(data []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	f, err := os.OpenFile(h.output, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size()+int64(len(data)) > 1<<30 {
		return errors.New("unsafe or full output")
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}
