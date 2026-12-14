package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Deliberately accept only normal, single-question queries. Reject compressed
// query names and other opcodes instead of maintaining a recursive DNS parser.
func question(b []byte) (name string, kind uint16, end int, err error) {
	bad := errors.New("malformed DNS question")
	if len(b) < 17 || len(b) > 4096 || b[2]&0xf8 != 0 || b[3]&0x0f != 0 || binary.BigEndian.Uint16(b[4:6]) != 1 || binary.BigEndian.Uint32(b[6:10]) != 0 {
		return "", 0, 0, bad
	}
	i := 12
	var labels []string
	for {
		if i >= len(b) {
			return "", 0, 0, bad
		}
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(b) {
			return "", 0, 0, bad
		}
		part := strings.ToLower(string(b[i : i+n]))
		if !label.MatchString(part) {
			return "", 0, 0, bad
		}
		labels = append(labels, part)
		i += n
	}
	name = strings.Join(labels, ".")
	if len(name) > 253 || i+4 > len(b) || binary.BigEndian.Uint16(b[i+2:i+4]) != 1 {
		return "", 0, 0, bad
	}
	// Bytes after the question are forwarded upstream, so allow them only as a
	// single additional record (the EDNS OPT record); never as unparsed trailers.
	additional := binary.BigEndian.Uint16(b[10:12])
	if additional > 1 || (additional == 0 && i+4 != len(b)) {
		return "", 0, 0, bad
	}
	return name, binary.BigEndian.Uint16(b[i : i+2]), i + 4, nil
}

func answer(q []byte, end int, rcode byte) []byte {
	r := append([]byte(nil), q[:end]...)
	r[2] = (q[2] & 1) | 0x80
	r[3] = 0x80 | rcode
	for i := 6; i < 12; i++ {
		r[i] = 0
	}
	return r
}

func validateQuery(q []byte, domain string) (end int, reply []byte, forward bool) {
	name, kind, end, err := question(q)
	if err != nil {
		return 0, nil, false
	}
	if name != domain && !strings.HasSuffix(name, "."+domain) {
		return end, answer(q, end, 5), false
	}
	// IPv6 is intentionally unavailable during this migration. NODATA prevents
	// clients from selecting an unreachable Tailgate AAAA address.
	if kind == 28 {
		return end, answer(q, end, 0), false
	}
	if kind != 1 {
		return end, answer(q, end, 5), false
	}
	return end, nil, true
}

func exchangeTCP(c net.Conn, q []byte) ([]byte, error) {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	frame := make([]byte, 2+len(q))
	binary.BigEndian.PutUint16(frame, uint16(len(q)))
	copy(frame[2:], q)
	if _, err := c.Write(frame); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n < 12 || n > 4096 {
		return nil, errors.New("invalid frame")
	}
	response := make([]byte, n)
	if _, err := io.ReadFull(c, response); err != nil {
		return nil, err
	}
	return response, nil
}

// echoesQuery checks the header and question of an upstream reply.
func echoesQuery(q, response []byte, end int) bool {
	return len(response) >= end &&
		len(response) <= 4096 &&
		bytes.Equal(q[:2], response[:2]) &&
		response[2]&0x80 != 0 &&
		bytes.Equal(q[4:6], response[4:6]) &&
		bytes.Equal(q[12:end], response[12:end])
}

// truncatedReply reports an upstream reply that set TC; it is never forwarded.
func truncatedReply(response []byte) bool { return response[2]&2 != 0 }

func validResponse(q, response []byte, end int, pool netip.Prefix) bool {
	return echoesQuery(q, response, end) && !truncatedReply(response) && recordsInPool(response, end, pool)
}

// recordsInPool parses every answer, authority and additional record and
// requires the parse to consume the reply exactly. Every IPv4 address record
// must lie inside the destination pool: only pool addresses are routed through
// the gateway, so any other address would send a client somewhere this bridge
// never approved.
func recordsInPool(r []byte, end int, pool netip.Prefix) bool {
	count := int(binary.BigEndian.Uint16(r[6:8])) + int(binary.BigEndian.Uint16(r[8:10])) + int(binary.BigEndian.Uint16(r[10:12]))
	i := end
	for n := 0; n < count; n++ {
		var ok bool
		if i, ok = skipName(r, i); !ok || i+10 > len(r) {
			return false
		}
		kind, class := binary.BigEndian.Uint16(r[i:i+2]), binary.BigEndian.Uint16(r[i+2:i+4])
		size := int(binary.BigEndian.Uint16(r[i+8 : i+10]))
		i += 10
		if i+size > len(r) {
			return false
		}
		if kind == 1 && (class != 1 || size != 4 || !pool.Contains(netip.AddrFrom4([4]byte(r[i:i+4])))) {
			return false
		}
		i += size
	}
	return i == len(r)
}

func skipName(b []byte, i int) (int, bool) {
	for labels := 0; labels < 128; labels++ {
		if i >= len(b) {
			return 0, false
		}
		n := int(b[i])
		switch {
		case n == 0:
			return i + 1, true
		case n&0xc0 == 0xc0:
			return i + 2, i+2 <= len(b)
		case n > 63:
			return 0, false
		default:
			i += 1 + n
		}
	}
	return 0, false
}

func resolve(q []byte, upstream, domain, network string, pool netip.Prefix) []byte {
	end, reply, forward := validateQuery(q, domain)
	if !forward {
		return reply
	}
	c, err := net.DialTimeout(network, upstream, 2*time.Second)
	if err != nil {
		return answer(q, end, 2)
	}
	defer c.Close()
	var response []byte
	if network == "tcp" {
		response, err = exchangeTCP(c, q)
	} else {
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = c.Write(q); err == nil {
			response = make([]byte, 4097)
			var n int
			n, err = c.Read(response)
			response = response[:n]
		}
	}
	if err == nil && network == "udp" && echoesQuery(q, response, end) && truncatedReply(response) {
		// Never relay a partial record set; the client retries over TCP.
		r := answer(q, end, 0)
		r[2] |= 2
		return r
	}
	if err != nil || !validResponse(q, response, end, pool) {
		return answer(q, end, 2)
	}
	// Legacy UDP requests have a 512-byte limit; EDNS requests are bounded to
	// 1232 bytes. A truncated reply causes the client's normal TCP retry.
	limit := 512
	if binary.BigEndian.Uint16(q[10:12]) != 0 {
		limit = 1232
	}
	if network == "udp" && len(response) > limit {
		r := answer(q, end, 0)
		r[2] |= 2
		return r
	}
	return response
}

func resolveTCP(q []byte, up *net.Conn, upstream, domain string, pool netip.Prefix) []byte {
	end, reply, forward := validateQuery(q, domain)
	if !forward {
		return reply
	}
	reused := *up != nil
	for attempt := 0; attempt < 2; attempt++ {
		if *up == nil {
			c, err := net.DialTimeout("tcp", upstream, 2*time.Second)
			if err != nil {
				return answer(q, end, 2)
			}
			*up = c
		}
		response, err := exchangeTCP(*up, q)
		if err == nil {
			if !validResponse(q, response, end, pool) {
				(*up).Close()
				*up = nil
				return answer(q, end, 2)
			}
			return response
		}
		(*up).Close()
		*up = nil
		if !reused {
			break
		}
		reused = false
	}
	return answer(q, end, 2)
}

type dnsServer struct {
	udp    net.PacketConn
	tcp    net.Listener
	once   sync.Once
	cancel context.CancelFunc
}

func (d *dnsServer) Close() { d.once.Do(func() { d.cancel(); _ = d.udp.Close(); _ = d.tcp.Close() }) }

func startDNS(parent context.Context, listen, upstream, domain string, pool netip.Prefix) (*dnsServer, error) {
	u, err := net.ListenPacket("udp4", listen)
	if err != nil {
		return nil, err
	}
	t, err := net.Listen("tcp4", listen)
	if err != nil {
		u.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	d := &dnsServer{udp: u, tcp: t, cancel: cancel}
	// Bound concurrency, memory, upstream work and slow TCP sessions independently.
	udpSlots := make(chan struct{}, 128)
	tcpSlots := make(chan struct{}, 128)
	go func() { <-ctx.Done(); d.Close() }()
	go func() {
		for {
			buf := make([]byte, 4097)
			n, peer, e := u.ReadFrom(buf)
			if e != nil {
				return
			}
			select {
			case udpSlots <- struct{}{}:
				go func(q []byte, p net.Addr) {
					defer func() { <-udpSlots }()
					r := resolve(q, upstream, domain, "udp", pool)
					if r != nil {
						_, _ = u.WriteTo(r, p)
					}
				}(buf[:n], peer)
			default:
			}
		}
	}()
	go func() {
		for {
			c, e := t.Accept()
			if e != nil {
				return
			}
			select {
			case tcpSlots <- struct{}{}:
				go func() {
					var up net.Conn
					defer func() {
						if up != nil {
							up.Close()
						}
						c.Close()
						<-tcpSlots
					}()
					for {
						_ = c.SetDeadline(time.Now().Add(5 * time.Second))
						var size [2]byte
						if _, e := io.ReadFull(c, size[:]); e != nil {
							return
						}
						n := int(binary.BigEndian.Uint16(size[:]))
						if n < 17 || n > 4096 {
							return
						}
						q := make([]byte, n)
						if _, e := io.ReadFull(c, q); e != nil {
							return
						}
						r := resolveTCP(q, &up, upstream, domain, pool)
						if r == nil {
							return
						}
						binary.BigEndian.PutUint16(size[:], uint16(len(r)))
						frame := append(size[:], r...)
						if _, e := c.Write(frame); e != nil {
							return
						}
						select {
						case <-ctx.Done():
							return
						default:
						}
					}
				}()
			default:
				c.Close()
			}
		}
	}()
	return d, nil
}
