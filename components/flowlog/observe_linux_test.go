package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTUN(t *testing.T) {
	if os.Getenv("ISOLATED_TUN_TEST") != "1" {
		t.Skip("requires disposable network namespace")
	}
	c, h := fixture(t)
	c, u := withTLS(t, c, h)
	tun, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	must(t, err)
	defer tun.Close()
	req, err := unix.NewIfreq(c.Interface)
	must(t, err)
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	must(t, unix.IoctlIfreq(int(tun.Fd()), unix.TUNSETIFF, req))
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	must(t, err)
	defer unix.Close(fd)
	must(t, req.SetInet4Addr(c.Reporter.Local.AsSlice()))
	must(t, unix.IoctlIfreq(fd, unix.SIOCSIFADDR, req))
	must(t, req.SetInet4Addr([]byte{255, 255, 255, 0}))
	must(t, unix.IoctlIfreq(fd, unix.SIOCSIFNETMASK, req))
	req.SetUint16(unix.IFF_UP)
	must(t, unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, req))
	quit := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { quit <- monitor(ctx, c, u) }()
	conn, err := net.Dial("udp4", "100.100.1.2:443")
	must(t, err)
	defer conn.Close()
	// Simulate peer traffic by injecting a valid IPv4 UDP packet into the TUN.
	b := make([]byte, 32)
	b[0], b[8], b[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	copy(b[12:], netip.MustParseAddr("100.100.1.2").AsSlice())
	copy(b[16:], c.Reporter.Local.AsSlice())
	binary.BigEndian.PutUint16(b[20:], 443)
	binary.BigEndian.PutUint16(b[22:], uint16(conn.LocalAddr().(*net.UDPAddr).Port))
	binary.BigEndian.PutUint16(b[24:], 12)
	copy(b[28:], "test")
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum > 65535 {
		sum = sum>>16 + sum&65535
	}
	binary.BigEndian.PutUint16(b[10:], ^uint16(sum))
	for i := 0; i < 80; i++ {
		select {
		case err := <-quit:
			t.Fatalf("observer exited %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		_, err = conn.Write([]byte("test"))
		must(t, err)
		_, err = tun.Write(b)
		must(t, err)
		data, err := os.ReadFile(h.output)
		if err != nil || len(data) == 0 {
			continue
		}
		var record struct {
			Flows []struct {
				Tx uint64 `json:"txBytes"`
				Rx uint64 `json:"rxBytes"`
			} `json:"virtualTraffic"`
		}
		must(t, json.Unmarshal(data, &record))
		if len(record.Flows) != 1 || record.Flows[0].Tx == 0 || record.Flows[0].Rx == 0 {
			t.Fatalf("unexpected counters %+v", record)
		}
		cancel()
		must(t, <-quit)
		t.Logf("received %+v", record)
		return
	}
	t.Fatal("no record")
}

func TestScope(t *testing.T) {
	c, _ := fixture(t)
	c.Endpoint = netip.MustParseAddrPort("100.100.1.2:8443")
	b := make([]byte, 24)
	b[0], b[3], b[9] = 0x45, 52, 6
	copy(b[12:], c.Reporter.Local.AsSlice())
	copy(b[16:], c.Endpoint.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[20:], 50000)
	binary.BigEndian.PutUint16(b[22:], c.Endpoint.Port())
	m := make(counters)
	m.add(c, b, true)
	binary.BigEndian.PutUint16(b[22:], 443)
	b[7] = 1
	m.add(c, b, true)
	b[7] = 0
	b[16] = 192
	m.add(c, b, true)
	b[16] = 100
	m.add(c, b, false)
	if len(m) != 0 {
		t.Fatal("counted excluded flow")
	}
	m.add(c, b, true)
	if len(m) != 1 {
		t.Fatal("missing TCP flow")
	}
}
