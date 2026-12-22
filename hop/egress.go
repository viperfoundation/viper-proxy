package hop

import (
	"context"
	"crypto/ecdh"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/viperfoundation/viper-proxy/wire"
)

// ErrNoRecord is what a Resolver returns for a name without records.
var ErrNoRecord = errors.New("no such dns record")

// Resolver turns a TON DNS name into the BOC of its record dictionary.
type Resolver func(ctx context.Context, name string) ([]byte, error)

// Resolve status bytes (first byte of a Resolved message).
const (
	ResolveOK       byte = 0
	ResolveNoRecord byte = 1
	ResolveFailed   byte = 2
)

// Egress peels the last layer and talks to sites and DHT nodes from its own IP, one UDP socket per circuit.
type Egress struct {
	Key          *ecdh.PrivateKey
	Resolve      Resolver
	AllowPrivate bool // tests only: lets circuits reach loopback/private addresses
	pc           *net.UDPConn
	tab          *table[*ecirc]
	mu           sync.Mutex
}

type ecirc struct {
	from netip.AddrPort // previous hop (ingress), or the client itself in 1-hop mode
	dst  netip.AddrPort
	site *net.UDPConn
}

func (eg *Egress) Listen(addr string) (net.Addr, error) {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	if eg.pc, err = net.ListenUDP("udp", a); err != nil {
		return nil, err
	}
	eg.tab = newTable[*ecirc]()
	return eg.pc.LocalAddr(), nil
}

func (eg *Egress) Serve(ctx context.Context) error {
	go func() { <-ctx.Done(); eg.pc.Close() }()
	go janitor(ctx, func(now time.Time) {
		eg.tab.sweep(now, func(_ [wire.EphSize]byte, e *entry[*ecirc]) {
			if e.v != nil && e.v.site != nil {
				e.v.site.Close()
			}
		})
	})
	return readLoop(ctx, eg.pc, eg.handle)
}

func (eg *Egress) handle(pkt []byte, fromAddr net.Addr) {
	from := addrPort(fromAddr)
	e, pt, err := eg.tab.open(eg.Key, pkt)
	if err != nil {
		debugf("egress: drop: %v", err)
		return
	}
	typ, addr, data, err := wire.Unpack(pt)
	if err != nil {
		return
	}
	eg.mu.Lock()
	if e.v == nil {
		e.v = &ecirc{}
	}
	c := e.v
	c.from = from
	eg.mu.Unlock()

	switch typ {
	case wire.Data:
		site, err := eg.siteConn(e, addr)
		if err != nil {
			debugf("egress: %v", err)
			return
		}
		site.Write(data)
	case wire.Resolve:
		if eg.Resolve == nil || len(data) == 0 || len(data) > 253 {
			return
		}
		go func(name string) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			boc, err := eg.Resolve(ctx, name)
			out := append([]byte{ResolveOK}, boc...)
			if errors.Is(err, ErrNoRecord) {
				out = []byte{ResolveNoRecord}
			} else if err != nil {
				out = []byte{ResolveFailed}
			}
			eg.send(e, wire.Resolved, netip.AddrPort{}, out)
		}(string(data))
	}
}

// siteConn binds a circuit to exactly one destination on its first Data packet.
func (eg *Egress) siteConn(e *entry[*ecirc], dst netip.AddrPort) (*net.UDPConn, error) {
	eg.mu.Lock()
	defer eg.mu.Unlock()
	c := e.v
	if c.site != nil {
		if c.dst != dst {
			return nil, errors.New("circuit bound to another destination")
		}
		return c.site, nil
	}
	if !eg.AllowPrivate && !public(dst.Addr()) {
		return nil, errors.New("destination not public: " + dst.String())
	}
	site, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(dst))
	if err != nil {
		return nil, err
	}
	c.site, c.dst = site, dst
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := site.Read(buf)
			if err != nil {
				return
			}
			eg.send(e, wire.Data, dst, buf[:n])
		}
	}()
	return site, nil
}

func (eg *Egress) send(e *entry[*ecirc], typ byte, addr netip.AddrPort, data []byte) {
	m, err := wire.Pack(typ, addr, data)
	if err != nil {
		return
	}
	eg.mu.Lock()
	to := e.v.from
	eg.mu.Unlock()
	eg.pc.WriteToUDPAddrPort(e.l.Seal(m), to)
}

func public(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback()
}
