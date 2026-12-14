package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func fixture() Config {
	return Config{Role: "hosted", Hostname: "migration", LoginServer: "https://control.example.com", Pool: "100.80.0.0/16", Domain: "mesh.example.com", TransitAddress: "10.231.0.2", TransitPeer: "10.231.0.3"}
}
func TestConfigBoundaries(t *testing.T) {
	if e := fixture().validate(); e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Pool = "0.0.0.0/0" }, func(c *Config) { c.Pool = "100.64.0.0/10" }, func(c *Config) { c.Pool = "100.100.0.0/16" }, func(c *Config) { c.Pool = "100.80.0.1/16" },
		func(c *Config) { c.TransitPeer = c.TransitAddress }, func(c *Config) { c.TransitPeer = "8.8.8.8" }, func(c *Config) { c.TransitPeer = "10.231.0.8" }, func(c *Config) { c.TransitAddress = "10.231.0.0" },
		func(c *Config) { c.Domain = "mesh.example.com\n" }, func(c *Config) { c.Hostname = "--reset" }, func(c *Config) { c.LoginServer = "http://control.example.com" }, func(c *Config) { c.LoginServer = "https://user:secret@control.example.com" }, func(c *Config) { c.AuthKeyFile = "/etc/shadow" },
	} {
		c := fixture()
		change(&c)
		if c.validate() == nil {
			t.Errorf("accepted unsafe config: %+v", c)
		}
	}
}
func query(name string, kind uint16) []byte {
	q := make([]byte, 12)
	q[0] = 17
	q[2] = 1
	q[5] = 1
	for _, s := range strings.Split(name, ".") {
		q = append(q, byte(len(s)))
		q = append(q, s...)
	}
	q = append(q, 0, byte(kind>>8), byte(kind), 0, 1)
	return q
}
func TestDNSBoundary(t *testing.T) {
	for _, name := range []string{"example.org", "notmesh.example.com", "mesh.example.com.evil.org"} {
		r := resolve(query(name, 1), "127.0.0.1:1", "mesh.example.com", "udp", testPool)
		if r[3]&15 != 5 {
			t.Fatal("external query was not refused")
		}
	}
	for _, name := range []string{"mesh.example.com", "server.mesh.example.com"} {
		r := resolve(query(name, 28), "127.0.0.1:1", "mesh.example.com", "udp", testPool)
		if r[3]&15 != 0 || binary.BigEndian.Uint16(r[6:8]) != 0 {
			t.Fatal("AAAA must be NODATA")
		}
	}
	q := query("server.mesh.example.com", 1)
	q[12] = 0xc0
	if resolve(q, "127.0.0.1:1", "mesh.example.com", "udp", testPool) != nil {
		t.Fatal("compression accepted")
	}
	q = query("server.mesh.example.com", 1)
	q[5] = 2
	if resolve(q, "127.0.0.1:1", "mesh.example.com", "udp", testPool) != nil {
		t.Fatal("multiple questions accepted")
	}
	q = query("server.mesh.example.com", 255)
	if resolve(q, "127.0.0.1:1", "mesh.example.com", "udp", testPool)[3]&15 != 5 {
		t.Fatal("ANY accepted")
	}
}
func TestDNSUDPAndTCP(t *testing.T) {
	u, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	tcp, e := net.Listen("tcp4", u.LocalAddr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	respond := func(q []byte) []byte {
		_, _, end, e := question(q)
		if e != nil {
			return nil
		}
		r := answer(q, end, 0)
		r[7] = 1
		r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 100, 80, 0, 2)
		return r
	}
	go func() {
		for {
			b := make([]byte, 4096)
			n, p, e := u.ReadFrom(b)
			if e != nil {
				return
			}
			u.WriteTo(respond(b[:n]), p)
		}
	}()
	go func() {
		for {
			c, e := tcp.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				var sz [2]byte
				io.ReadFull(c, sz[:])
				b := make([]byte, binary.BigEndian.Uint16(sz[:]))
				io.ReadFull(c, b)
				r := respond(b)
				binary.BigEndian.PutUint16(sz[:], uint16(len(r)))
				c.Write(append(sz[:], r...))
			}()
		}
	}()
	// Reserve the front port; the service opens both transports on it.
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	front := l.Addr().String()
	l.Close()
	d, e := startDNS(context.Background(), front, u.LocalAddr().String(), "mesh.example.com", testPool)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	for _, network := range []string{"udp", "tcp"} {
		q := query("server.mesh.example.com", 1)
		r := resolve(q, front, "mesh.example.com", network, testPool)
		if len(r) < 4 || string(r[len(r)-4:]) != string([]byte{100, 80, 0, 2}) {
			t.Fatalf("%s forwarding failed: %v", network, r)
		}
	}
	d.Close()
	time.Sleep(10 * time.Millisecond)
	if c, e := net.DialTimeout("tcp", front, 100*time.Millisecond); e == nil {
		c.Close()
		t.Fatal("DNS listener survived shutdown")
	}
}
func TestHostExecutionRefused(t *testing.T) {
	if e := run(fixture()); e == nil {
		t.Fatal("ordinary process could mutate host namespace")
	}
}
func FuzzQuestion(f *testing.F) {
	f.Add(query("server.mesh.example.com", 1))
	f.Add([]byte{0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, end, e := question(b)
		if e == nil {
			r := answer(b, end, 5)
			if len(r) < 17 {
				t.Fatal("invalid response")
			}
		}
	})
}

var testPool = netip.MustParsePrefix("100.80.0.0/16")

func mockDNSAnswer(q []byte) []byte {
	_, _, end, err := question(q)
	if err != nil {
		return nil
	}
	r := answer(q, end, 0)
	r[7] = 1
	return append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 100, 80, 0, 2)
}

func reservePort(tb testing.TB) string {
	tb.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func tcpDNSQuery(c net.Conn, q []byte) ([]byte, error) {
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return nil, err
	}
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame, uint16(len(q)))
	copy(frame[2:], q)
	if _, err := c.Write(frame); err != nil {
		return nil, err
	}
	var sz [2]byte
	if _, err := io.ReadFull(c, sz[:]); err != nil {
		return nil, err
	}
	r := make([]byte, binary.BigEndian.Uint16(sz[:]))
	if _, err := io.ReadFull(c, r); err != nil {
		return nil, err
	}
	return r, nil
}

func TestDNSUDPNotStarvedByIdleTCP(t *testing.T) {
	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	go func() {
		for {
			b := make([]byte, 4096)
			n, p, e := u.ReadFrom(b)
			if e != nil {
				return
			}
			if r := mockDNSAnswer(b[:n]); r != nil {
				_, _ = u.WriteTo(r, p)
			}
		}
	}()

	front := reservePort(t)
	d, err := startDNS(context.Background(), front, u.LocalAddr().String(), "mesh.example.com", testPool)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// Saturate all 128 TCP slots with idle connections.
	idle := make([]net.Conn, 0, 128)
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	for i := 0; i < 128; i++ {
		c, err := net.DialTimeout("tcp4", front, time.Second)
		if err != nil {
			t.Fatalf("dial idle tcp %d: %v", i, err)
		}
		idle = append(idle, c)
	}

	// Confirm all 128 TCP slots are held by checking that a 129th TCP connection is closed immediately.
	saturated := false
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		probe, err := net.DialTimeout("tcp4", front, 200*time.Millisecond)
		if err != nil {
			saturated = true
			break
		}
		_ = probe.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		var one [1]byte
		_, rerr := probe.Read(one[:])
		probe.Close()
		if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
			saturated = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !saturated {
		t.Fatal("expected 128 idle TCP connections to saturate TCP slots")
	}

	// Run 50 concurrent UDP queries and verify zero drops.
	const queries = 50
	var wg sync.WaitGroup
	errs := make(chan error, queries)
	for i := 0; i < queries; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			c, err := net.DialTimeout("udp4", front, time.Second)
			if err != nil {
				errs <- err
				return
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(time.Second))
			q := query("server.mesh.example.com", 1)
			binary.BigEndian.PutUint16(q[:2], id)
			if _, err := c.Write(q); err != nil {
				errs <- err
				return
			}
			buf := make([]byte, 512)
			n, err := c.Read(buf)
			if err != nil {
				errs <- err
				return
			}
			r := buf[:n]
			if len(r) < 4 || binary.BigEndian.Uint16(r[:2]) != id || string(r[len(r)-4:]) != string([]byte{100, 80, 0, 2}) {
				errs <- io.ErrUnexpectedEOF
			}
		}(uint16(i + 1))
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent UDP query failed under 128 idle TCP sessions: %v", err)
	}
}

func TestDNSTCPUpstreamReuse(t *testing.T) {
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()

	var dials atomic.Int64
	go func() {
		for {
			c, e := up.Accept()
			if e != nil {
				return
			}
			dials.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var sz [2]byte
					if _, e := io.ReadFull(conn, sz[:]); e != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(sz[:]))
					if _, e := io.ReadFull(conn, q); e != nil {
						return
					}
					r := mockDNSAnswer(q)
					binary.BigEndian.PutUint16(sz[:], uint16(len(r)))
					if _, e := conn.Write(append(sz[:], r...)); e != nil {
						return
					}
				}
			}(c)
		}
	}()

	front := reservePort(t)
	d, err := startDNS(context.Background(), front, up.Addr().String(), "mesh.example.com", testPool)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	client, err := net.DialTimeout("tcp4", front, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// Refused and AAAA queries must be answered locally without dialing upstream.
	refused, err := tcpDNSQuery(client, query("example.org", 1))
	if err != nil {
		t.Fatalf("refused query failed: %v", err)
	}
	if refused[3]&15 != 5 {
		t.Fatalf("expected REFUSED rcode 5, got %d", refused[3]&15)
	}
	aaaa, err := tcpDNSQuery(client, query("server.mesh.example.com", 28))
	if err != nil {
		t.Fatalf("AAAA query failed: %v", err)
	}
	if aaaa[3]&15 != 0 || binary.BigEndian.Uint16(aaaa[6:8]) != 0 {
		t.Fatalf("expected AAAA NODATA, got rcode=%d ancount=%d", aaaa[3]&15, binary.BigEndian.Uint16(aaaa[6:8]))
	}
	if got := dials.Load(); got != 0 {
		t.Fatalf("expected 0 upstream dials for local-only queries, got %d", got)
	}

	// 100 sequential A queries on one client TCP session should use exactly 1 upstream TCP dial.
	for i := 0; i < 100; i++ {
		q := query("server.mesh.example.com", 1)
		id := uint16(i + 1)
		binary.BigEndian.PutUint16(q[:2], id)
		r, err := tcpDNSQuery(client, q)
		if err != nil {
			t.Fatalf("query %d failed: %v", i, err)
		}
		if len(r) < 4 || binary.BigEndian.Uint16(r[:2]) != id || string(r[len(r)-4:]) != string([]byte{100, 80, 0, 2}) {
			t.Fatalf("query %d unexpected response: %v", i, r)
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("expected 1 upstream TCP dial for 100 sequential queries, got %d", got)
	}
}

func TestDNSTCPStaleUpstreamRetry(t *testing.T) {
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()

	var dials atomic.Int64
	firstClosed := make(chan struct{})
	go func() {
		for {
			c, e := up.Accept()
			if e != nil {
				return
			}
			n := dials.Add(1)
			go func(conn net.Conn, connNum int64) {
				defer func() {
					conn.Close()
					if connNum == 1 {
						close(firstClosed)
					}
				}()
				var sz [2]byte
				if _, e := io.ReadFull(conn, sz[:]); e != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(sz[:]))
				if _, e := io.ReadFull(conn, q); e != nil {
					return
				}
				r := mockDNSAnswer(q)
				binary.BigEndian.PutUint16(sz[:], uint16(len(r)))
				_, _ = conn.Write(append(sz[:], r...))
			}(c, n)
		}
	}()

	front := reservePort(t)
	d, err := startDNS(context.Background(), front, up.Addr().String(), "mesh.example.com", testPool)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	client, err := net.DialTimeout("tcp4", front, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	q1 := query("server.mesh.example.com", 1)
	binary.BigEndian.PutUint16(q1[:2], 1)
	r1, err := tcpDNSQuery(client, q1)
	if err != nil {
		t.Fatalf("first query failed: %v", err)
	}
	if len(r1) < 4 || string(r1[len(r1)-4:]) != string([]byte{100, 80, 0, 2}) {
		t.Fatalf("first query unexpected response: %v", r1)
	}

	<-firstClosed

	q2 := query("server.mesh.example.com", 1)
	binary.BigEndian.PutUint16(q2[:2], 2)
	r2, err := tcpDNSQuery(client, q2)
	if err != nil {
		t.Fatalf("second query after upstream close failed: %v", err)
	}
	if r2[3]&15 != 0 || len(r2) < 4 || binary.BigEndian.Uint16(r2[:2]) != 2 || string(r2[len(r2)-4:]) != string([]byte{100, 80, 0, 2}) {
		t.Fatalf("second query did not recover via redial: rcode=%d resp=%v", r2[3]&15, r2)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("expected 2 upstream dials after stale-socket retry, got %d", got)
	}
}

func BenchmarkDNSTCPPersistentSession(b *testing.B) {
	up, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer up.Close()

	var dials atomic.Int64
	go func() {
		for {
			c, e := up.Accept()
			if e != nil {
				return
			}
			dials.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var sz [2]byte
					if _, e := io.ReadFull(conn, sz[:]); e != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(sz[:]))
					if _, e := io.ReadFull(conn, q); e != nil {
						return
					}
					r := mockDNSAnswer(q)
					binary.BigEndian.PutUint16(sz[:], uint16(len(r)))
					if _, e := conn.Write(append(sz[:], r...)); e != nil {
						return
					}
				}
			}(c)
		}
	}()

	front := reservePort(b)
	d, err := startDNS(context.Background(), front, up.Addr().String(), "mesh.example.com", testPool)
	if err != nil {
		b.Fatal(err)
	}
	defer d.Close()

	client, err := net.DialTimeout("tcp4", front, time.Second)
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()

	q := query("server.mesh.example.com", 1)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		binary.BigEndian.PutUint16(q[:2], uint16(i+1))
		r, err := tcpDNSQuery(client, q)
		if err != nil {
			b.Fatalf("query %d failed: %v", i, err)
		}
		if len(r) < 4 || r[3]&15 != 0 {
			b.Fatalf("query %d unexpected response: %v", i, r)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(dials.Load())/float64(b.N), "upstream-dials/op")
}

func TestQuestionRejectsUnparsedTrailers(t *testing.T) {
	q := query("server.mesh.example.com", 1)
	if _, _, _, err := question(append(append([]byte(nil), q...), 0xde, 0xad)); err == nil {
		t.Fatal("trailing bytes without an additional record were accepted")
	}
	edns := append(append([]byte(nil), q...), 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0)
	edns[11] = 1
	if _, _, _, err := question(edns); err != nil {
		t.Fatalf("single EDNS OPT record rejected: %v", err)
	}
	two := append([]byte(nil), edns...)
	two[11] = 2
	if _, _, _, err := question(two); err == nil {
		t.Fatal("multiple additional records accepted")
	}
}

func TestResponsesMustAnswerInsideThePool(t *testing.T) {
	q := query("server.mesh.example.com", 1)
	_, _, end, err := question(q)
	if err != nil {
		t.Fatal(err)
	}
	inside := mockDNSAnswer(q)
	if !validResponse(q, inside, end, testPool) {
		t.Fatal("pool answer rejected")
	}
	outside := append([]byte(nil), inside...)
	copy(outside[len(outside)-4:], []byte{203, 0, 113, 7})
	if validResponse(q, outside, end, testPool) {
		t.Fatal("answer outside the destination pool accepted")
	}
	cut := inside[:len(inside)-2]
	if validResponse(q, cut, end, testPool) {
		t.Fatal("malformed answer accepted")
	}
	if validResponse(q, append(append([]byte(nil), inside...), 0xff), end, testPool) {
		t.Fatal("trailing bytes after the records accepted")
	}
	extra := append(append([]byte(nil), inside...), 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 203, 0, 113, 7)
	extra[11] = 1
	if validResponse(q, extra, end, testPool) {
		t.Fatal("out-of-pool address in the additional section accepted")
	}
	truncated := append([]byte(nil), inside...)
	truncated[2] |= 2
	if validResponse(q, truncated, end, testPool) {
		t.Fatal("truncated upstream reply would be forwarded")
	}
}

func FuzzValidResponse(f *testing.F) {
	q := query("server.mesh.example.com", 1)
	f.Add(mockDNSAnswer(q))
	f.Fuzz(func(t *testing.T, r []byte) {
		_, _, end, _ := question(q)
		_ = validResponse(q, r, end, testPool)
	})
}
