package hop_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/ton/dns"
	"github.com/xssnick/tonutils-go/tvm/cell"

	"github.com/viperfoundation/viper-proxy/client"
	"github.com/viperfoundation/viper-proxy/hop"
	"github.com/viperfoundation/viper-proxy/wire"
)

// site is a UDP echo server that records which source addresses it saw.
type site struct {
	pc   *net.UDPConn
	mu   sync.Mutex
	seen map[string]bool
}

func newSite(t *testing.T) *site {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &site{pc: pc, seen: map[string]bool{}}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			s.mu.Lock()
			s.seen[from.String()] = true
			s.mu.Unlock()
			pc.WriteToUDP(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return s
}

func (s *site) sources() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]bool{}
	for k := range s.seen {
		m[k] = true
	}
	return m
}

type net2 struct {
	cfg        client.Config
	egressAddr netip.AddrPort
	ingAddr    string
}

func siteRecords(adnl []byte) []byte {
	h := sha256.Sum256([]byte("site"))
	rec := cell.BeginCell().MustStoreRef(cell.BeginCell().MustStoreUInt(0xad01, 16).MustStoreSlice(adnl, 256).MustStoreUInt(0, 8).EndCell()).EndCell()
	d := cell.NewDict(256)
	d.Set(cell.BeginCell().MustStoreSlice(h[:], 256).EndCell(), rec)
	return d.AsCell().ToBOC()
}

// start runs an egress (and, if twoHops, an ingress) on loopback.
func start(t *testing.T, twoHops bool) net2 {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ek, _ := ecdh.X25519().GenerateKey(rand.Reader)
	eg := &hop.Egress{Key: ek, AllowPrivate: true, Resolve: func(_ context.Context, name string) ([]byte, error) {
		if name == "known.ton" {
			return siteRecords(bytes.Repeat([]byte{7}, 32)), nil
		}
		return nil, hop.ErrNoRecord
	}}
	ea, err := eg.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go eg.Serve(ctx)
	n := net2{egressAddr: ea.(*net.UDPAddr).AddrPort()}
	n.cfg = client.Config{Egress: ea.String(), EgressKey: wire.PublicHex(ek), OneHop: !twoHops}
	if twoHops {
		ik, _ := ecdh.X25519().GenerateKey(rand.Reader)
		in := &hop.Ingress{Key: ik, Egress: map[netip.AddrPort]bool{n.egressAddr: true}}
		ia, err := in.Listen("127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go in.Serve(ctx)
		n.ingAddr = ia.String()
		n.cfg.Ingress, n.cfg.IngressKey = ia.String(), wire.PublicHex(ik)
	}
	return n
}

func roundTrip(t *testing.T, c *client.Conn, dst *net.UDPAddr, msg string) {
	t.Helper()
	if _, err := c.WriteTo([]byte(msg), dst); err != nil {
		t.Fatal(err)
	}
	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		n, from, err := c.ReadFrom(buf)
		if err == nil && from.String() == dst.String() {
			got <- string(buf[:n])
		}
	}()
	select {
	case s := <-got:
		if s != "echo:"+msg {
			t.Fatalf("got %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no reply through the tunnel")
	}
}

func TestTwoHopsEcho(t *testing.T) {
	n := start(t, true)
	s := newSite(t)
	c, err := client.Dial(n.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dst := s.pc.LocalAddr().(*net.UDPAddr)
	for i := 0; i < 5; i++ {
		roundTrip(t, c, dst, "ping")
	}
	roundTrip(t, c, dst, string(bytes.Repeat([]byte("b"), 2000))) // largest cell
	// The site only ever saw the egress (one socket per circuit), never the client's socket.
	for src := range s.sources() {
		if src == c.LocalAddr().String() {
			t.Fatal("site saw the client address")
		}
	}
	if len(s.sources()) != 1 {
		t.Fatalf("one circuit should use one egress port, saw %v", s.sources())
	}
}

func TestPerDestinationCircuits(t *testing.T) {
	n := start(t, true)
	a, b := newSite(t), newSite(t)
	c, _ := client.Dial(n.cfg)
	defer c.Close()
	roundTrip(t, c, a.pc.LocalAddr().(*net.UDPAddr), "x")
	roundTrip(t, c, b.pc.LocalAddr().(*net.UDPAddr), "y")
	if c.Circuits.Load() != 2 {
		t.Fatalf("circuits %d, want 2", c.Circuits.Load())
	}
	var pa, pb string
	for k := range a.sources() {
		pa = k
	}
	for k := range b.sources() {
		pb = k
	}
	if pa == pb {
		t.Fatal("two sites saw the same egress source port: circuits are linkable")
	}
}

func TestOneHopEcho(t *testing.T) {
	n := start(t, false)
	s := newSite(t)
	c, err := client.Dial(n.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip(t, c, s.pc.LocalAddr().(*net.UDPAddr), "one")
}

func TestResolveThroughEgress(t *testing.T) {
	for _, two := range []bool{true, false} {
		n := start(t, two)
		c, _ := client.Dial(n.cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		d, err := c.Resolve(ctx, "known.ton")
		if err != nil {
			t.Fatal(err)
		}
		id, inStorage := d.GetSiteRecord()
		if inStorage || !bytes.Equal(id, bytes.Repeat([]byte{7}, 32)) {
			t.Fatalf("site record %x %v", id, inStorage)
		}
		if _, err := c.Resolve(ctx, "missing.ton"); err != dns.ErrNoSuchRecord {
			t.Fatalf("missing: %v", err)
		}
		cancel()
		c.Close()
	}
}

func TestIngressRefusesUnknownEgress(t *testing.T) {
	n := start(t, true)
	s := newSite(t)
	// A second egress the ingress does not know: the client config points at it.
	ek, _ := ecdh.X25519().GenerateKey(rand.Reader)
	rogue := &hop.Egress{Key: ek, AllowPrivate: true}
	ra, _ := rogue.Listen("127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rogue.Serve(ctx)
	cfg := n.cfg
	cfg.Egress, cfg.EgressKey = ra.String(), wire.PublicHex(ek)
	c, _ := client.Dial(cfg)
	defer c.Close()
	c.WriteTo([]byte("x"), s.pc.LocalAddr())
	time.Sleep(300 * time.Millisecond)
	if len(s.sources()) != 0 {
		t.Fatal("ingress forwarded to an egress outside its list")
	}
}

func TestEgressRefusesPrivateByDefault(t *testing.T) {
	ek, _ := ecdh.X25519().GenerateKey(rand.Reader)
	eg := &hop.Egress{Key: ek}
	ea, _ := eg.Listen("127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go eg.Serve(ctx)
	s := newSite(t)
	c, _ := client.Dial(client.Config{Egress: ea.String(), EgressKey: wire.PublicHex(ek), OneHop: true})
	defer c.Close()
	c.WriteTo([]byte("x"), s.pc.LocalAddr())
	time.Sleep(300 * time.Millisecond)
	if len(s.sources()) != 0 {
		t.Fatal("egress reached a loopback address")
	}
}

// A packet captured between client and ingress, sent again, must not reach the site a second time.
func TestReplayAtIngressDropped(t *testing.T) {
	n := start(t, true)
	// A tap between client and ingress: forwards and remembers client packets.
	tap, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer tap.Close()
	ingress, _ := net.ResolveUDPAddr("udp", n.ingAddr)
	var captured []byte
	var clientAddr *net.UDPAddr
	var mu sync.Mutex
	up, _ := net.DialUDP("udp", nil, ingress)
	defer up.Close()
	go func() {
		buf := make([]byte, 65536)
		for {
			k, from, err := tap.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			if captured == nil {
				captured = append([]byte(nil), buf[:k]...)
			}
			clientAddr = from
			mu.Unlock()
			up.Write(buf[:k])
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			k, err := up.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			to := clientAddr
			mu.Unlock()
			tap.WriteToUDP(buf[:k], to)
		}
	}()
	cfg := n.cfg
	cfg.Ingress = tap.LocalAddr().String()
	c, _ := client.Dial(cfg)
	defer c.Close()

	counter := make(chan int, 16)
	s2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer s2.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, err := s2.ReadFromUDP(buf); err != nil {
				return
			}
			counter <- 1
		}
	}()
	c.WriteTo([]byte("once"), s2.LocalAddr())
	<-counter
	mu.Lock()
	up.Write(captured) // replay straight to the ingress
	mu.Unlock()
	select {
	case <-counter:
		t.Fatal("replayed packet reached the site")
	case <-time.After(400 * time.Millisecond):
	}
}

// tap sits between client and ingress, forwards both ways and records client datagram sizes.
func tap(t *testing.T, ingress string) (string, func() map[int]bool) {
	tp, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	t.Cleanup(func() { tp.Close() })
	ing, _ := net.ResolveUDPAddr("udp", ingress)
	up, _ := net.DialUDP("udp", nil, ing)
	t.Cleanup(func() { up.Close() })
	var mu sync.Mutex
	sizes := map[int]bool{}
	var client *net.UDPAddr
	go func() {
		buf := make([]byte, 65536)
		for {
			k, from, err := tp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			sizes[k], client = true, from
			mu.Unlock()
			up.Write(buf[:k])
		}
	}()
	go func() {
		buf := make([]byte, 65536)
		for {
			k, err := up.Read(buf)
			if err != nil {
				return
			}
			mu.Lock()
			to := client
			mu.Unlock()
			tp.WriteToUDP(buf[:k], to)
		}
	}()
	return tp.LocalAddr().String(), func() map[int]bool {
		mu.Lock()
		defer mu.Unlock()
		m := map[int]bool{}
		for k := range sizes {
			m[k] = true
		}
		return m
	}
}

func TestCellSizesOnTheWire(t *testing.T) {
	// Every client datagram is a cell size plus overhead plus 0..MaxPad random bytes, whatever the payload.
	n := start(t, true)
	s := newSite(t)
	addr, sizes := tap(t, n.ingAddr)
	cfg := n.cfg
	cfg.Ingress = addr
	c, err := client.Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 20; i++ {
		for _, l := range []int{1, 50, 100, 234, 600, 1000, 1258, 1500, 2048} {
			c.WriteTo(make([]byte, l), s.pc.LocalAddr())
		}
	}
	time.Sleep(200 * time.Millisecond)
	classes := map[int]int{}
	for k := range sizes() {
		ok := false
		for _, cs := range wire.Cells {
			base := cs + 2*wire.Overhead + 18 + 2
			if k >= base && k <= base+wire.MaxPad {
				ok = true
				classes[cs]++
			}
		}
		if !ok {
			t.Fatalf("datagram size %d is not cell+overhead+pad", k)
		}
	}
	if len(classes) != len(wire.Cells) {
		t.Fatalf("classes %v", classes)
	}
	for cs, distinct := range classes {
		if distinct < 10 {
			t.Fatalf("cell %d: only %d distinct lengths, padding not random", cs, distinct)
		}
	}
}
