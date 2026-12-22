// Package hop runs the two relays of a Viper Proxy circuit.
//
// Ingress: sees the client's IP and the egress address, never the site. Egress: sees the site, never the
// client's IP (only the ingress address). Neither sees HTTP: they carry ADNL datagrams that are themselves
// encrypted end to end between the client and the site.
package hop

import (
	"context"
	"crypto/ecdh"
	"errors"
	"log"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/viperfoundation/viper-proxy/wire"
)

const (
	idleTimeout = 10 * time.Minute
	tombstone   = time.Hour // an expired circuit id stays refused this long, so old packets cannot be replayed into a new window
	maxCircuits = 20000
)

// table maps circuit ids (the client's ephemeral key) to per-circuit state, with expiry and tombstones.
type table[T any] struct {
	mu   sync.Mutex
	m    map[[wire.EphSize]byte]*entry[T]
	dead map[[wire.EphSize]byte]time.Time
}

type entry[T any] struct {
	l    *wire.Layer
	last time.Time
	v    T
}

func newTable[T any]() *table[T] {
	return &table[T]{m: map[[wire.EphSize]byte]*entry[T]{}, dead: map[[wire.EphSize]byte]time.Time{}}
}

// open authenticates pkt, creating the circuit on its first valid packet.
func (t *table[T]) open(key *ecdh.PrivateKey, pkt []byte) (*entry[T], []byte, error) {
	if len(pkt) < wire.Overhead {
		return nil, nil, wire.ErrShort
	}
	id := [wire.EphSize]byte(pkt[:wire.EphSize])
	t.mu.Lock()
	e, dead := t.m[id], !t.dead[id].IsZero()
	full := len(t.m) >= maxCircuits
	t.mu.Unlock()
	if dead {
		return nil, nil, wire.ErrReplay
	}
	fresh := e == nil
	if fresh {
		if full {
			return nil, nil, errors.New("hop: circuit table full")
		}
		l, err := wire.NewHop(key, pkt)
		if err != nil {
			return nil, nil, err
		}
		e = &entry[T]{l: l}
	}
	pt, err := e.l.Open(pkt)
	if err != nil {
		return nil, nil, err
	}
	t.mu.Lock()
	if fresh {
		if old := t.m[id]; old != nil { // lost a race with a concurrent first packet
			e = old
		} else {
			t.m[id] = e
		}
	}
	e.last = time.Now()
	t.mu.Unlock()
	return e, pt, nil
}

func (t *table[T]) get(id [wire.EphSize]byte) *entry[T] {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[id]
}

// sweep expires idle circuits and calls drop for each one.
func (t *table[T]) sweep(now time.Time, drop func(id [wire.EphSize]byte, e *entry[T])) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id, e := range t.m {
		if now.Sub(e.last) > idleTimeout {
			delete(t.m, id)
			t.dead[id] = now
			drop(id, e)
		}
	}
	for id, at := range t.dead {
		if now.Sub(at) > tombstone {
			delete(t.dead, id)
		}
	}
}

func janitor(ctx context.Context, f func(time.Time)) {
	tk := time.NewTicker(time.Minute)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tk.C:
			f(now)
		}
	}
}

// readLoop works on any net.PacketConn, so the client-facing side of the ingress can be another transport.
func readLoop(ctx context.Context, pc net.PacketConn, handle func(pkt []byte, from net.Addr)) error {
	buf := make([]byte, 65536)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		handle(append([]byte(nil), buf[:n]...), from)
	}
}

func addrPort(a net.Addr) netip.AddrPort {
	u, ok := a.(*net.UDPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	ap := u.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

var Debug = false

func debugf(f string, a ...any) {
	if Debug {
		log.Printf(f, a...)
	}
}
