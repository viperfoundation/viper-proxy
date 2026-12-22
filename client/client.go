// Package client is the phone side of Viper Proxy: a net.PacketConn for adnl.NewMultiNetReader /
// adnl.NewGatewayWithNetManager that sends every ADNL datagram through ingress and egress, plus a TON DNS
// resolver that asks the egress. The only socket it keeps is one link (UDP, TLS-443 or CDN) to the first hop;
// select.go chooses it and changes it when it dies or a faster one works again.
package client

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xssnick/tonutils-go/ton/dns"
	"github.com/xssnick/tonutils-go/tvm/cell"

	"github.com/viperfoundation/viper-proxy/wire"
)

// Ingress is one first hop. Anyone can run one; clients get them from a signed list (see list.go).
type Ingress struct {
	UDP   string `json:"udp,omitempty"`   // host:port, the fast path
	TLS   string `json:"tls,omitempty"`   // host:port (443), the TLS look-alike fallback
	Key   string `json:"key"`             // hex X25519 public key
	Cover string `json:"cover,omitempty"` // TLS server name to look like (a real site the ingress proxies probes to)
	CDN   string `json:"cdn,omitempty"`   // https://front.example/secret-path: WebSocket through a CDN or reverse proxy
}

// Config names the hops. OneHop = client straight to egress (for measurements only: the egress then sees the
// client's IP). Without it a config that names no ingress is an error, never a silent 1-hop link.
type Config struct {
	OneHop     bool      `json:"one_hop,omitempty"`
	Ingress    string    `json:"ingress,omitempty"`     // single UDP ingress host:port (short form)
	IngressKey string    `json:"ingress_key,omitempty"` // its hex X25519 public key
	Ingresses  []Ingress `json:"ingresses,omitempty"`
	SignedList []byte    `json:"signed_list,omitempty"` // a list from SignList, checked against ListKey
	ListKey    string    `json:"list_key,omitempty"`    // hex Ed25519 public key that signs ingress lists
	Egress     string    `json:"egress"`                // ip:port, as the ingress reaches it
	EgressKey  string    `json:"egress_key"`
	// Transport replaces UDP on the fast path (tests). Nil = UDP.
	Transport Transport `json:"-"`
	// Network names the network the device is on (from the OS, e.g. a Wi-Fi or carrier id); the mode that
	// worked there is tried first next time. Only a hash of it is kept, on the device. Empty = no memory.
	Network  string `json:"network,omitempty"`
	ModeFile string `json:"mode_file,omitempty"` // on-device file for that memory; empty = this process only
	CDNRoots []byte `json:"cdn_roots,omitempty"` // PEM CA for a self-hosted front; empty = system roots
	// ProbeTimeout is how long a link gets to answer a ping (2 tries) before it counts as blocked.
	ProbeTimeout time.Duration `json:"-"`
	Stagger      time.Duration `json:"-"` // happy-eyeballs delay before the next link is tried; 0 = 250 ms
	HealthEvery  time.Duration `json:"-"` // ping on the link in use; no answer = choose again; 0 = 30 s
	Reprobe      time.Duration `json:"-"` // on TLS or CDN, try the faster modes again this often; 0 = 5 min
}

// Transport is the pluggable client-to-ingress link. Each Write is one whole layer packet and each Read
// returns one. The layers do not change with the transport.
type Transport interface {
	Dial(addr string) (net.Conn, error)
}

// UDP is the default Transport.
type UDP struct{}

func (UDP) Dial(addr string) (net.Conn, error) { return net.Dial("udp", addr) }

// circuitIdle: a circuit unused this long is dropped and a new one (new keys, new egress port) is made on demand.
// It is shorter than the hops' idle timeout, so the client never reuses an id a hop has expired.
const circuitIdle = 5 * time.Minute

type Conn struct {
	link     net.Conn // the link to the first hop (UDP, TLS or CDN); guarded by mu
	mode     string
	cfg      Config
	cands    []cand
	kick     chan struct{}
	egress   netip.AddrPort
	egKey    *ecdh.PublicKey
	ingKey   *ecdh.PublicKey // nil in 1-hop mode
	in       chan packet
	done     chan struct{}
	closeOne sync.Once

	mu    sync.Mutex
	byDst map[netip.AddrPort]*circuit
	byEph map[[wire.EphSize]byte]*circuit

	// Via is the link in use, e.g. "udp 192.0.2.1:9000" or "tls 192.0.2.1:443"; read it with Link() once
	// the Conn runs (the selector may change it). Tried lists what failed at Dial.
	Via   string
	Tried []string

	// Counters for the overhead measurement: datagrams on the wire vs the ADNL datagrams inside.
	WireOut, WireIn, PayloadOut, PayloadIn, Circuits atomic.Int64
}

type circuit struct {
	inner, outer *wire.Layer
	dst          netip.AddrPort
	reply        chan []byte
	ping         chan struct{} // set on a liveness-probe circuit
	last         atomic.Int64
}

type packet struct {
	data []byte
	from netip.AddrPort
}

// Dial races the ingresses' links (UDP, then TLS-443, then CDN; ingresses in random order; the mode that
// worked last on cfg.Network first) and keeps the first that answers a ping. See select.go.
func Dial(cfg Config) (*Conn, error) {
	eg, err := netip.ParseAddrPort(cfg.Egress)
	if err != nil {
		return nil, fmt.Errorf("egress must be ip:port: %w", err)
	}
	c := &Conn{egress: eg, in: make(chan packet, 1024), done: make(chan struct{}),
		byDst: map[netip.AddrPort]*circuit{}, byEph: map[[wire.EphSize]byte]*circuit{}}
	if c.egKey, err = wire.ParsePublic(cfg.EgressKey); err != nil {
		return nil, fmt.Errorf("egress key: %w", err)
	}
	entries, err := cfg.entries()
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 && len(cfg.SignedList) == 0 && !cfg.OneHop {
		return nil, errors.New("viper-proxy: no ingress configured")
	}
	if cfg.OneHop { // asked for by name, and nothing else: an ingress next to it would be a mistake
		if len(entries) > 0 || len(cfg.SignedList) > 0 {
			return nil, errors.New("viper-proxy: one_hop set together with an ingress")
		}
		if c.link, err = net.Dial("udp", cfg.Egress); err != nil {
			return nil, err
		}
		c.Via = "udp " + cfg.Egress + " (1 hop)"
		go c.readLoop(c.link)
		go c.janitor()
		return c, nil
	}
	if cfg.ProbeTimeout == 0 {
		cfg.ProbeTimeout = 2 * time.Second
	}
	if cfg.Stagger == 0 {
		cfg.Stagger = 250 * time.Millisecond
	}
	if cfg.HealthEvery == 0 {
		cfg.HealthEvery = 30 * time.Second
	}
	if cfg.Reprobe == 0 {
		cfg.Reprobe = 5 * time.Minute
	}
	c.cfg, c.kick = cfg, make(chan struct{}, 1)
	c.cands = candidates(cfg, entries, &c.Tried)
	cd, conn, tried, err := race(c.cands, cfg.ProbeTimeout, cfg.Stagger)
	c.Tried = append(c.Tried, tried...)
	if err != nil {
		return nil, fmt.Errorf("viper-proxy: no ingress answered: %s", strings.Join(c.Tried, "; "))
	}
	c.use(cd, conn)
	go c.janitor()
	go c.maintain()
	return c, nil
}

// entries is every ingress the config names: inline ones and those of a valid signed list.
func (cfg Config) entries() ([]Ingress, error) {
	entries := append([]Ingress(nil), cfg.Ingresses...)
	if cfg.Ingress != "" {
		entries = append(entries, Ingress{UDP: cfg.Ingress, Key: cfg.IngressKey})
	}
	if len(cfg.SignedList) > 0 {
		l, err := VerifyList(cfg.SignedList, cfg.ListKey, time.Now())
		if err != nil {
			return nil, err
		}
		entries = append(entries, l.Ingresses...)
	}
	return entries, nil
}

// use makes conn the link. Circuits survive a new link to the same ingress (it follows a circuit to the
// client's newest link); for another ingress they are dropped and made again on demand.
func (c *Conn) use(cd cand, conn net.Conn) {
	c.mu.Lock()
	old := c.link
	if c.ingKey != nil && !c.ingKey.Equal(cd.key) {
		clear(c.byDst)
		clear(c.byEph)
	}
	c.link, c.ingKey, c.mode = conn, cd.key, cd.mode
	c.Via = cd.mode + " " + cd.addr
	c.mu.Unlock()
	if old != nil {
		old.Close()
	}
	remember(c.cfg, cd.mode)
	go c.readLoop(conn)
}

func (c *Conn) current() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.link
}

// Link is the link in use now, e.g. "cdn https://front.example/path".
func (c *Conn) Link() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Via
}

// maintain changes the link when it dies (read error, or no answer to the health ping) and moves back to a
// faster mode when one answers again. It never falls back to a direct connection: with no link, packets
// are dropped until one answers.
func (c *Conn) maintain() {
	health := time.NewTicker(c.cfg.HealthEvery)
	defer health.Stop()
	reprobe := time.NewTicker(c.cfg.Reprobe)
	defer reprobe.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-c.kick:
			c.reselect(c.cands)
		case <-health.C:
			if !c.ping(c.cfg.ProbeTimeout) {
				c.reselect(c.cands)
			}
		case <-reprobe.C:
			c.mu.Lock()
			rank := modeRank[c.mode]
			c.mu.Unlock()
			var faster []cand
			for _, cd := range c.cands {
				if modeRank[cd.mode] < rank {
					faster = append(faster, cd)
				}
			}
			if len(faster) > 0 {
				c.reselect(faster)
			}
		}
	}
}

// reselect races cs and switches to the winner. If nothing answers and the link in use is dead, it tries
// again after a probe timeout.
func (c *Conn) reselect(cs []cand) {
	full := len(cs) == len(c.cands)
	cd, conn, _, err := race(cs, c.cfg.ProbeTimeout, c.cfg.Stagger)
	select {
	case <-c.done:
		if conn != nil {
			conn.Close()
		}
		return
	default:
	}
	if err != nil {
		if full {
			time.AfterFunc(c.cfg.ProbeTimeout, c.wake)
		}
		return
	}
	c.use(cd, conn)
}

func (c *Conn) wake() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// ping sends a liveness probe on a throwaway circuit, twice, and waits for the ingress's answer.
func (c *Conn) ping(timeout time.Duration) bool {
	ci, err := c.newCircuit()
	if err != nil {
		return false
	}
	ci.ping = make(chan struct{}, 1)
	defer c.dropCircuit(ci)
	for i := 0; i < 2; i++ {
		pkt := ci.outer.Seal(wire.Frame(wire.Ping()))
		c.WireOut.Add(int64(len(pkt)))
		c.current().Write(pkt)
		select {
		case <-ci.ping:
			return true
		case <-time.After(timeout / 2):
		}
	}
	return false
}

func (c *Conn) newCircuit() (*circuit, error) {
	ci := &circuit{reply: make(chan []byte, 1)}
	var err error
	if ci.inner, err = wire.NewClient(c.egKey); err != nil {
		return nil, err
	}
	id := ci.inner.Eph
	c.mu.Lock()
	ingKey := c.ingKey
	c.mu.Unlock()
	if ingKey != nil {
		if ci.outer, err = wire.NewClient(ingKey); err != nil {
			return nil, err
		}
		id = ci.outer.Eph
	}
	ci.last.Store(time.Now().UnixNano())
	c.mu.Lock()
	c.byEph[id] = ci
	c.mu.Unlock()
	return ci, nil
}

func (c *Conn) dropCircuit(ci *circuit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ci.outer != nil {
		delete(c.byEph, ci.outer.Eph)
	} else {
		delete(c.byEph, ci.inner.Eph)
	}
	if c.byDst[ci.dst] == ci {
		delete(c.byDst, ci.dst)
	}
}

func (c *Conn) send(ci *circuit, typ byte, addr netip.AddrPort, data []byte) error {
	m, err := wire.Pack(typ, addr, data)
	if err != nil {
		return err
	}
	pkt := ci.inner.Seal(m)
	if ci.outer != nil {
		pkt = ci.outer.Seal(wire.Frame(wire.Route(c.egress, pkt)))
	}
	ci.last.Store(time.Now().UnixNano())
	c.WireOut.Add(int64(len(pkt)))
	_, err = c.current().Write(pkt)
	return err
}

// WriteTo sends one ADNL datagram to addr over the circuit for that destination (made on first use).
func (c *Conn) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("viper-proxy: not a UDP address")
	}
	dst := ua.AddrPort()
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	c.mu.Lock()
	ci := c.byDst[dst]
	c.mu.Unlock()
	if ci == nil {
		var err error
		if ci, err = c.newCircuit(); err != nil {
			return 0, err
		}
		ci.dst = dst
		c.Circuits.Add(1)
		c.mu.Lock()
		if old := c.byDst[dst]; old != nil {
			c.mu.Unlock()
			c.dropCircuit(ci)
			ci = old
		} else {
			c.byDst[dst] = ci
			c.mu.Unlock()
		}
	}
	c.PayloadOut.Add(int64(len(p)))
	return len(p), c.send(ci, wire.Data, dst, p)
}

func (c *Conn) readLoop(link net.Conn) {
	buf := make([]byte, 65536)
	for {
		n, err := link.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || !isUDP(link) {
				if c.kick != nil && c.current() == link {
					c.wake() // the link in use died (TLS or CDN connection closed): choose again now
				}
				return
			}
			select {
			case <-c.done:
				return
			default:
				time.Sleep(10 * time.Millisecond)
				continue // e.g. ICMP port unreachable while a hop restarts
			}
		}
		c.WireIn.Add(int64(n))
		if n < wire.Overhead {
			continue
		}
		pkt := buf[:n]
		c.mu.Lock()
		ci := c.byEph[[wire.EphSize]byte(pkt[:wire.EphSize])]
		c.mu.Unlock()
		if ci == nil {
			continue
		}
		if ci.outer != nil {
			if pkt, err = ci.outer.Open(pkt); err != nil {
				continue
			}
			if pkt, err = wire.Unframe(pkt); err != nil {
				continue
			}
			if ci.ping != nil {
				select {
				case ci.ping <- struct{}{}:
				default:
				}
				continue
			}
		}
		pt, err := ci.inner.Open(pkt)
		if err != nil {
			continue
		}
		typ, _, data, err := wire.Unpack(pt)
		if err != nil {
			continue
		}
		ci.last.Store(time.Now().UnixNano())
		switch typ {
		case wire.Data:
			c.PayloadIn.Add(int64(len(data)))
			select {
			case c.in <- packet{data, ci.dst}: // the circuit's own destination, not what the egress claims
			case <-c.done:
				return
			}
		case wire.Resolved:
			select {
			case ci.reply <- data:
			default:
			}
		}
	}
}

func (c *Conn) janitor() {
	tk := time.NewTicker(30 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-tk.C:
			cut := time.Now().Add(-circuitIdle).UnixNano()
			var old []*circuit
			c.mu.Lock()
			for _, ci := range c.byEph {
				if ci.last.Load() < cut {
					old = append(old, ci)
				}
			}
			c.mu.Unlock()
			for _, ci := range old {
				c.dropCircuit(ci)
			}
		}
	}
}

func (c *Conn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pk := <-c.in:
		return copy(p, pk.data), net.UDPAddrFromAddrPort(pk.from), nil
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *Conn) Close() error {
	c.closeOne.Do(func() { close(c.done); c.current().Close() })
	return nil
}

func isUDP(l net.Conn) bool { _, ok := l.(*net.UDPConn); return ok }

func (c *Conn) LocalAddr() net.Addr { return c.current().LocalAddr() }

// Deadlines are not used by tonutils-go's MultiNetManager.
func (c *Conn) SetDeadline(time.Time) error      { return nil }
func (c *Conn) SetReadDeadline(time.Time) error  { return nil }
func (c *Conn) SetWriteDeadline(time.Time) error { return nil }

// Resolve asks the egress to resolve a TON DNS name, on a fresh circuit used for this one question.
// The client never talks to liteservers itself.
func (c *Conn) Resolve(ctx context.Context, name string) (*dns.Domain, error) {
	ci, err := c.newCircuit()
	if err != nil {
		return nil, err
	}
	defer c.dropCircuit(ci)
	c.Circuits.Add(1)
	tk := time.NewTicker(3 * time.Second) // UDP may drop the question; ask again on the same circuit
	defer tk.Stop()
	for {
		if err := c.send(ci, wire.Resolve, netip.AddrPort{}, []byte(name)); err != nil {
			return nil, err
		}
		select {
		case r := <-ci.reply:
			return parseResolved(r)
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tk.C:
		}
	}
}

func parseResolved(r []byte) (*dns.Domain, error) {
	if len(r) == 0 {
		return nil, errors.New("viper-proxy: empty resolve answer")
	}
	switch r[0] {
	case 1:
		return nil, dns.ErrNoSuchRecord
	case 0:
	default:
		return nil, errors.New("viper-proxy: egress could not resolve")
	}
	d := &dns.Domain{Records: cell.NewDict(256)}
	if len(r) > 1 {
		root, err := cell.FromBOC(r[1:])
		if err != nil {
			return nil, err
		}
		if d.Records, err = root.BeginParse().ToDict(256); err != nil {
			return nil, err
		}
	}
	return d, nil
}
