package wire

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"net/netip"
	"testing"
)

func pair(t *testing.T) (c, h *Layer, first []byte) {
	t.Helper()
	hopKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c, err := NewClient(hopKey.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	first = c.Seal([]byte("hello"))
	h, err = NewHop(hopKey, first)
	if err != nil {
		t.Fatal(err)
	}
	return c, h, first
}

func TestLayerRoundTrip(t *testing.T) {
	c, h, first := pair(t)
	pt, err := h.Open(first)
	if err != nil || string(pt) != "hello" {
		t.Fatalf("hop open: %q %v", pt, err)
	}
	back := h.Seal([]byte("world"))
	pt, err = c.Open(back)
	if err != nil || string(pt) != "world" {
		t.Fatalf("client open: %q %v", pt, err)
	}
	if len(first) != len("hello")+Overhead {
		t.Fatalf("overhead %d", len(first)-5)
	}
}

func TestLayerDirectionsDiffer(t *testing.T) {
	// A hop must not accept its own reply as a forward packet (reflection).
	_, h, _ := pair(t)
	if _, err := h.Open(h.Seal([]byte("x"))); err == nil {
		t.Fatal("reflected packet accepted")
	}
}

func TestLayerTamper(t *testing.T) {
	c, h, _ := pair(t)
	p := c.Seal([]byte("abc"))
	for _, i := range []int{EphSize + 3, HeaderSize + 1, len(p) - 1} {
		q := bytes.Clone(p)
		q[i] ^= 1
		if _, err := h.Open(q); err == nil {
			t.Fatalf("tampered byte %d accepted", i)
		}
	}
	if _, err := h.Open(p[:Overhead-1]); err != ErrShort {
		t.Fatalf("short: %v", err)
	}
}

func TestWrongHopKey(t *testing.T) {
	hopKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c, _ := NewClient(hopKey.PublicKey())
	p := c.Seal([]byte("x"))
	h, err := NewHop(other, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Open(p); err == nil {
		t.Fatal("opened with the wrong hop key")
	}
}

func TestLowOrderEphRejected(t *testing.T) {
	hopKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p := make([]byte, Overhead+4) // all-zero public key = low-order point
	if _, err := NewHop(hopKey, p); err == nil {
		t.Fatal("zero eph accepted")
	}
}

func TestReplay(t *testing.T) {
	c, h, first := pair(t)
	if _, err := h.Open(first); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Open(first); err != ErrReplay {
		t.Fatalf("replay: %v", err)
	}
	// out of order inside the window is fine, once
	var ps [][]byte
	for i := 0; i < 10; i++ {
		ps = append(ps, c.Seal([]byte{byte(i)}))
	}
	for i := 9; i >= 0; i-- {
		if _, err := h.Open(ps[i]); err != nil {
			t.Fatalf("reordered %d: %v", i, err)
		}
	}
	for i := range ps {
		if _, err := h.Open(ps[i]); err != ErrReplay {
			t.Fatalf("replayed %d: %v", i, err)
		}
	}
	// older than the window is dropped
	old := c.Seal([]byte("old"))
	for i := 0; i < WindowSize+1; i++ {
		h.Open(c.Seal(nil))
	}
	if _, err := h.Open(old); err != ErrReplay {
		t.Fatalf("too old: %v", err)
	}
}

func TestReplayForgedCounterDoesNotAdvance(t *testing.T) {
	// A forged packet with a huge counter must not move the window (auth before mark).
	c, h, _ := pair(t)
	p := c.Seal([]byte("a"))
	q := bytes.Clone(p)
	for i := EphSize; i < HeaderSize; i++ {
		q[i] ^= 0xff
	}
	h.Open(q)
	if _, err := h.Open(p); err != nil {
		t.Fatalf("genuine packet dropped after forgery: %v", err)
	}
}

func TestWindow(t *testing.T) {
	var w Window
	if w.Mark(0) {
		t.Fatal("counter 0 accepted")
	}
	for _, c := range []uint64{1, 3, 2, 100, 37, 38} {
		if !w.Mark(c) {
			t.Fatalf("fresh %d rejected", c)
		}
	}
	for _, c := range []uint64{1, 2, 3, 37, 38, 100} {
		if w.Mark(c) {
			t.Fatalf("dup %d accepted", c)
		}
	}
	if !w.Mark(99) || w.Mark(100-WindowSize) {
		t.Fatal("window edge wrong")
	}
}

func TestPackCells(t *testing.T) {
	ap := netip.MustParseAddrPort("192.0.2.1:30303")
	seen := map[int]bool{}
	for _, n := range []int{0, 1, 200, 235, 236, 900, 1259, 1260, MaxPayload} {
		m, err := Pack(Data, ap, make([]byte, n))
		if err != nil {
			t.Fatalf("%d: %v", n, err)
		}
		ok := false
		for _, c := range Cells {
			ok = ok || len(m) == c
		}
		if !ok {
			t.Fatalf("payload %d -> %d bytes, not a cell size", n, len(m))
		}
		seen[len(m)] = true
		typ, a, d, err := Unpack(m)
		if err != nil || typ != Data || a != ap || len(d) != n {
			t.Fatalf("unpack %d: %v %v %d %v", n, typ, a, len(d), err)
		}
	}
	if len(seen) != len(Cells) {
		t.Fatalf("cells used %v", seen)
	}
	if _, err := Pack(Data, ap, make([]byte, MaxPayload+1)); err != ErrTooBig {
		t.Fatalf("too big: %v", err)
	}
	m, _ := Pack(Data, ap, []byte("x"))
	if _, _, _, err := Unpack(m[:len(m)-1]); err == nil {
		t.Fatal("non-cell size accepted")
	}
	m[19], m[20] = 0xff, 0xff
	if _, _, _, err := Unpack(m); err == nil {
		t.Fatal("bad length accepted")
	}
}

func TestPackIPv6AndRoute(t *testing.T) {
	ap := netip.MustParseAddrPort("[2001:db8::1]:443")
	m, _ := Pack(Data, ap, []byte("q"))
	_, a, _, _ := Unpack(m)
	if a != ap {
		t.Fatal(a)
	}
	eg := netip.MustParseAddrPort("198.51.100.2:9100")
	inner := bytes.Repeat([]byte("i"), Overhead+3)
	r := Route(eg, inner)
	a, in, err := Unroute(r)
	if err != nil || a != eg || !bytes.Equal(in, inner) {
		t.Fatal(a, in, err)
	}
	if _, _, err := Unroute(r[:10]); err == nil {
		t.Fatal("short route accepted")
	}
}

func TestKeyFile(t *testing.T) {
	p := t.TempDir() + "/k"
	k1, err := LoadOrCreateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateKey(p)
	if err != nil || !k1.Equal(k2) {
		t.Fatal("key not persisted", err)
	}
	pub, err := ParsePublic(PublicHex(k1))
	if err != nil || !pub.Equal(k1.PublicKey()) {
		t.Fatal("public hex round trip", err)
	}
}

// No low-entropy field on the wire: the counter is masked, so consecutive packets differ in all 8 bytes.
func TestCounterMasked(t *testing.T) {
	c, _, _ := pair(t)
	var prev []byte
	for i := 0; i < 50; i++ {
		p := c.Seal([]byte("x"))
		f := p[EphSize:HeaderSize]
		if bytes.Count(f, []byte{0}) > 3 {
			t.Fatalf("packet %d counter field looks unmasked: %x", i, f)
		}
		if prev != nil && bytes.Equal(f, prev) {
			t.Fatal("counter field repeats")
		}
		prev = bytes.Clone(f)
	}
}
