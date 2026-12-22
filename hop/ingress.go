package hop

import (
	"context"
	"crypto/ecdh"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/viperfoundation/viper-proxy/wire"
)

// Ingress takes packets from clients, peels its layer and forwards the inner packet to an allowed egress.
type Ingress struct {
	Key    *ecdh.PrivateKey
	Egress map[netip.AddrPort]bool // only these egresses are reachable: the ingress is not an open UDP relay
	// Clients is the client-facing UDP socket made by Listen. More links (the TLS-443 transport) are added
	// with AddLink: any net.PacketConn that delivers whole layer packets works, the layers do not change.
	Clients net.PacketConn
	links   []net.PacketConn
	up      *net.UDPConn
	tab     *table[*icirc]
	mu      sync.Mutex
	byInner map[[wire.EphSize]byte]*entry[*icirc]
}

type icirc struct {
	client net.Addr       // updated on every authenticated packet (NAT rebinding)
	link   net.PacketConn // the transport the client last used
	egress netip.AddrPort
	inner  [wire.EphSize]byte
}

// Listen binds the client-facing socket on addr and an upstream socket for the egress side.
func (in *Ingress) Listen(addr string) (net.Addr, error) {
	var err error
	if in.Clients == nil {
		if in.Clients, err = net.ListenPacket("udp", addr); err != nil {
			return nil, err
		}
	}
	if in.up, err = net.ListenUDP("udp", nil); err != nil {
		in.Clients.Close()
		return nil, err
	}
	in.tab, in.byInner = newTable[*icirc](), map[[wire.EphSize]byte]*entry[*icirc]{}
	return in.Clients.LocalAddr(), nil
}

// AddLink adds another client-facing transport; call before Serve.
func (in *Ingress) AddLink(pc net.PacketConn) { in.links = append(in.links, pc) }

func (in *Ingress) Serve(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		in.Clients.Close()
		in.up.Close()
		for _, l := range in.links {
			l.Close()
		}
	}()
	go janitor(ctx, func(now time.Time) {
		in.tab.sweep(now, func(_ [wire.EphSize]byte, e *entry[*icirc]) {
			in.mu.Lock()
			delete(in.byInner, e.v.inner)
			in.mu.Unlock()
		})
	})
	go readLoop(ctx, in.up, in.fromEgress)
	for _, l := range in.links {
		go readLoop(ctx, l, func(pkt []byte, from net.Addr) { in.fromClient(l, pkt, from) })
	}
	return readLoop(ctx, in.Clients, func(pkt []byte, from net.Addr) { in.fromClient(in.Clients, pkt, from) })
}

func (in *Ingress) fromClient(link net.PacketConn, pkt []byte, from net.Addr) {
	e, pt, err := in.tab.open(in.Key, pkt)
	if err != nil {
		debugf("ingress: drop from client: %v", err)
		return
	}
	body, err := wire.Unframe(pt)
	if err != nil {
		return
	}
	if wire.IsPing(body) {
		link.WriteTo(e.l.Seal(wire.Frame(wire.Pong())), from)
		return
	}
	eg, inner, err := wire.Unroute(body)
	if err != nil || !in.Egress[eg] {
		debugf("ingress: egress %v not allowed", eg)
		return
	}
	id := [wire.EphSize]byte(inner[:wire.EphSize])
	in.mu.Lock()
	if e.v == nil {
		if in.byInner[id] != nil { // an inner circuit belongs to exactly one outer circuit
			in.mu.Unlock()
			return
		}
		e.v = &icirc{egress: eg, inner: id}
		in.byInner[id] = e
	}
	ok := e.v.inner == id && e.v.egress == eg
	e.v.client, e.v.link = from, link
	in.mu.Unlock()
	if ok {
		in.up.WriteToUDPAddrPort(inner, eg)
	}
}

func (in *Ingress) fromEgress(pkt []byte, fromAddr net.Addr) {
	from := addrPort(fromAddr)
	if len(pkt) < wire.Overhead || !in.Egress[from] {
		return
	}
	in.mu.Lock()
	e := in.byInner[[wire.EphSize]byte(pkt[:wire.EphSize])]
	var to net.Addr
	var link net.PacketConn
	if e != nil && e.v.egress == from {
		to, link = e.v.client, e.v.link
	}
	in.mu.Unlock()
	if to != nil {
		link.WriteTo(e.l.Seal(wire.Frame(pkt)), to)
	}
}
