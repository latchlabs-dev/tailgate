package main

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"tailscale.com/logtail"
	"tailscale.com/types/ipproto"
	"tailscale.com/types/netlogtype"
)

// Activate only after binding to the named TUN. Limit the portion copied
// into user space to a fixed IPv4 header and the two transport ports.
func openTun(name string, local netip.Addr) (int, error) {
	nic, err := net.InterfaceByName(name)
	if err != nil {
		return -1, err
	}
	flags, err := os.ReadFile("/sys/class/net/" + nic.Name + "/tun_flags")
	bits, parseErr := strconv.ParseUint(strings.TrimSpace(string(flags)), 0, 32)
	if err != nil || parseErr != nil || bits&unix.IFF_TUN == 0 {
		return -1, errors.New("expected TUN device")
	}
	addrs, err := nic.Addrs()
	if err != nil {
		return -1, err
	}
	found := false
	for _, a := range addrs {
		if p, e := netip.ParsePrefix(a.String()); e == nil && p.Addr() == local {
			found = true
		}
	}
	if !found {
		return -1, errors.New("reporter address missing on TUN")
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return -1, err
	}
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 0x45, Jf: 6},
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 6},
		{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, K: 0x3fff, Jt: 4},
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 9},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 6, Jt: 1},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: 17, Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K, K: 24},
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},
	}
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	err = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog)
	if err == nil {
		var proto [2]byte
		binary.BigEndian.PutUint16(proto[:], unix.ETH_P_ALL)
		err = unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: binary.NativeEndian.Uint16(proto[:]), Ifindex: nic.Index})
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

type counters map[netlogtype.Connection]netlogtype.Counts

func (m counters) add(c config, b []byte, tx bool) {
	if len(b) != 24 || b[0] != 0x45 || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
		return
	}
	length := uint64(binary.BigEndian.Uint16(b[2:]))
	proto := ipproto.Proto(b[9])
	if !(proto == ipproto.TCP && length >= 40 || proto == ipproto.UDP && length >= 28) {
		return
	}
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[20:]))
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(b[22:]))
	if !tx {
		src, dst = dst, src
	}
	if src.Addr() != c.Reporter.Local || !c.Reporter.Mesh.Contains(dst.Addr()) || (proto == ipproto.TCP && (dst == c.Endpoint || src == c.Endpoint)) {
		return
	}
	key := netlogtype.Connection{Proto: proto, Src: src, Dst: dst}
	counts, ok := m[key]
	if !ok && len(m) >= 4096 {
		return
	}
	if tx {
		counts.TxPackets++
		counts.TxBytes += length
	} else {
		counts.RxPackets++
		counts.RxBytes += length
	}
	m[key] = counts
}

func (m counters) entries(id identity, start, end time.Time) []logtail.LogEntry[netlogtype.Message] {
	var entries []logtail.LogEntry[netlogtype.Message]
	for k, v := range m {
		if len(entries) == 0 || len(entries[len(entries)-1].Value.VirtualTraffic) >= 64 {
			entries = append(entries, logtail.LogEntry[netlogtype.Message]{Value: netlogtype.Message{NodeID: id.Node, Start: start, End: end}})
		}
		msg := &entries[len(entries)-1].Value
		msg.VirtualTraffic = append(msg.VirtualTraffic, netlogtype.ConnectionCounts{Connection: k, Counts: v})
	}
	return entries
}

func observe(c config, u logtail.Config) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return monitor(ctx, c, u)
}
func monitor(ctx context.Context, c config, u logtail.Config) error {
	fd, err := openTun(c.Interface, c.Reporter.Local)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	queue := make(chan []logtail.LogEntry[netlogtype.Message], 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for batch := range queue {
			if _, err := logtail.UploadLogs(context.Background(), u, slices.Values(batch)); err != nil {
				// The transport error may include the private stream URL.
				log.Print("flow upload failed; unsent records dropped")
			}
		}
	}()
	defer func() { close(queue); <-done }()
	start := time.Now().UTC()
	m := make(counters)
	flush := func() {
		end := time.Now().UTC()
		if len(m) != 0 {
			select {
			case queue <- m.entries(c.Reporter, start, end):
			default:
				log.Print("flow queue full; window dropped")
			}
			if len(m) == 4096 {
				log.Print("flow window reached capacity; additional flows may be missing")
			}
			clear(m)
		}
		start = end
	}
	defer flush()
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	var b [24]byte
	for ctx.Err() == nil {
		if time.Since(start) >= 5*time.Second {
			flush()
		}
		n, e := unix.Poll(poll, 200)
		if e == unix.EINTR || n == 0 && e == nil {
			continue
		}
		if e != nil {
			return e
		}
		if poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return errors.New("TUN unavailable")
		}
		size, from, e := unix.Recvfrom(fd, b[:], 0)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != nil {
			return e
		}
		addr, ok := from.(*unix.SockaddrLinklayer)
		if ok {
			m.add(c, b[:size], addr.Pkttype == unix.PACKET_OUTGOING)
		}
	}
	return nil
}
