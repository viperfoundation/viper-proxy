// Package wire is one Viper Proxy layer (X25519 + HKDF-SHA256 + ChaCha20-Poly1305), its replay window
// and the fixed-size message cells. The format is in SPEC.md.
package wire

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	EphSize    = 32
	HeaderSize = EphSize + 8                            // ephemeral public key + counter
	Overhead   = HeaderSize + chacha20poly1305.Overhead // 56 bytes per layer
	WindowSize = 64
)

var (
	ErrShort   = errors.New("wire: packet too short")
	ErrReplay  = errors.New("wire: replayed or too old")
	ErrAuth    = errors.New("wire: authentication failed")
	ErrTooBig  = errors.New("wire: payload larger than the biggest cell")
	ErrBadCell = errors.New("wire: malformed cell")
)

// Layer is one direction pair of keys between the client and one hop for one circuit.
type Layer struct {
	Eph        [EphSize]byte // the client's ephemeral public key; it doubles as the circuit id on the wire
	send, recv cipher.AEAD
	hp         []byte // header-protection key: hides the counter so no low-entropy field is on the wire
	mu         sync.Mutex
	ctr        uint64
	win        Window
}

// NewClient starts a circuit layer towards a hop: a fresh ephemeral X25519 key per call, sent as its
// Elligator 2 representative (uniform random bytes on the wire).
func NewClient(hop *ecdh.PublicKey) (*Layer, error) {
	e, rep, err := newEphemeral()
	if err != nil {
		return nil, err
	}
	shared, err := e.ECDH(hop)
	if err != nil {
		return nil, err
	}
	return derive(shared, rep[:], hop.Bytes(), true)
}

// NewHop derives the hop side of the layer from the first packet's ephemeral key representative.
func NewHop(static *ecdh.PrivateKey, pkt []byte) (*Layer, error) {
	if len(pkt) < Overhead {
		return nil, ErrShort
	}
	pub, err := publicFromRepresentative(pkt[:EphSize])
	if err != nil {
		return nil, err
	}
	shared, err := static.ECDH(pub) // fails on low-order points (all-zero shared secret)
	if err != nil {
		return nil, err
	}
	return derive(shared, pkt[:EphSize], static.PublicKey().Bytes(), false)
}

func derive(shared, eph, static []byte, client bool) (*Layer, error) {
	salt := append(append([]byte{}, eph...), static...)
	k, err := hkdf.Key(sha256.New, shared, salt, "viper-proxy v1 layer", 96)
	if err != nil {
		return nil, err
	}
	fwd, _ := chacha20poly1305.New(k[:32])   // client -> hop
	bwd, _ := chacha20poly1305.New(k[32:64]) // hop -> client
	l := &Layer{hp: k[64:]}
	copy(l.Eph[:], eph)
	if client {
		l.send, l.recv = fwd, bwd
	} else {
		l.send, l.recv = bwd, fwd
	}
	return l, nil
}

func nonce(c uint64) []byte {
	n := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(n[4:], c)
	return n
}

// Seal returns eph || masked counter || AEAD(pt). The associated data is eph || the plain counter.
// The counter is XORed with sha256(hp || tag)[:8] (like QUIC header protection), so after the key every byte looks random.
func (l *Layer) Seal(pt []byte) []byte {
	l.mu.Lock()
	l.ctr++
	c := l.ctr
	l.mu.Unlock()
	out := make([]byte, HeaderSize, HeaderSize+len(pt)+chacha20poly1305.Overhead)
	copy(out, l.Eph[:])
	binary.BigEndian.PutUint64(out[EphSize:], c)
	out = l.send.Seal(out, nonce(c), pt, out[:HeaderSize])
	m := l.mask(out)
	for i := range 8 {
		out[EphSize+i] ^= m[i]
	}
	return out
}

func (l *Layer) mask(pkt []byte) [32]byte {
	return sha256.Sum256(append(append([]byte{}, l.hp...), pkt[len(pkt)-chacha20poly1305.Overhead:]...))
}

// Open authenticates a packet of this circuit and drops replays. The window moves only after authentication.
func (l *Layer) Open(pkt []byte) ([]byte, error) {
	if len(pkt) < Overhead {
		return nil, ErrShort
	}
	if [EphSize]byte(pkt[:EphSize]) != l.Eph {
		return nil, ErrAuth
	}
	m := l.mask(pkt)
	hdr := make([]byte, HeaderSize)
	copy(hdr, pkt[:HeaderSize])
	for i := range 8 {
		hdr[EphSize+i] ^= m[i]
	}
	c := binary.BigEndian.Uint64(hdr[EphSize:])
	l.mu.Lock()
	fresh := l.win.Check(c)
	l.mu.Unlock()
	if !fresh {
		return nil, ErrReplay
	}
	pt, err := l.recv.Open(nil, nonce(c), pkt[HeaderSize:], hdr)
	if err != nil {
		return nil, ErrAuth
	}
	l.mu.Lock()
	fresh = l.win.Mark(c)
	l.mu.Unlock()
	if !fresh {
		return nil, ErrReplay
	}
	return pt, nil
}

// Window is a 64-packet sliding replay window (RFC 6479 style, one word). Counter 0 is never valid.
type Window struct{ top, bits uint64 } // bit i set = counter top-i seen

func (w *Window) Check(c uint64) bool {
	if c == 0 {
		return false
	}
	if c > w.top {
		return true
	}
	d := w.top - c
	return d < WindowSize && w.bits&(1<<d) == 0
}

func (w *Window) Mark(c uint64) bool {
	if !w.Check(c) {
		return false
	}
	if c > w.top {
		if s := c - w.top; s >= WindowSize {
			w.bits = 0
		} else {
			w.bits <<= s
		}
		w.top = c
		w.bits |= 1
		return true
	}
	w.bits |= 1 << (w.top - c)
	return true
}

// Message types inside the innermost (egress) layer.
const (
	Data     byte = 1 // a raw ADNL datagram; addr = site/DHT node (to egress) or its source (from egress)
	Resolve  byte = 2 // data = a TON DNS name; egress resolves it through its own liteservers
	Resolved byte = 3 // data = status byte + BOC of the domain's record dictionary
)

const msgHeader = 1 + addrSize + 2

// Cells are the only plaintext sizes the egress layer carries, so a hop or an observer sees one of three sizes.
var Cells = []int{256, 1280, 2080}

var MaxPayload = Cells[len(Cells)-1] - msgHeader // 2059 >= tonutils-go's 2048-byte read buffer

// Pack builds type || addr || len || data || zero padding up to the smallest cell that fits.
func Pack(typ byte, addr netip.AddrPort, data []byte) ([]byte, error) {
	n := msgHeader + len(data)
	for _, size := range Cells {
		if n <= size {
			b := make([]byte, size)
			b[0] = typ
			putAddr(b[1:], addr)
			binary.BigEndian.PutUint16(b[1+addrSize:], uint16(len(data)))
			copy(b[msgHeader:], data)
			return b, nil
		}
	}
	return nil, ErrTooBig
}

func Unpack(b []byte) (typ byte, addr netip.AddrPort, data []byte, err error) {
	ok := false
	for _, size := range Cells {
		ok = ok || len(b) == size
	}
	if !ok {
		return 0, addr, nil, ErrBadCell
	}
	n := int(binary.BigEndian.Uint16(b[1+addrSize:]))
	if msgHeader+n > len(b) {
		return 0, addr, nil, ErrBadCell
	}
	return b[0], getAddr(b[1:]), b[msgHeader : msgHeader+n], nil
}

// MaxPad is the largest random padding added inside the client-to-ingress layer, so datagram lengths on
// that link are not a fixed signature.
const MaxPad = 63

// Frame is the ingress layer's plaintext in both directions: len[2] || body || 0..MaxPad random bytes.
func Frame(body []byte) []byte {
	var n [1]byte
	rand.Read(n[:])
	pad := int(n[0]) % (MaxPad + 1)
	b := make([]byte, 2+len(body)+pad)
	binary.BigEndian.PutUint16(b, uint16(len(body)))
	copy(b[2:], body)
	rand.Read(b[2+len(body):])
	return b
}

func Unframe(b []byte) ([]byte, error) {
	if len(b) < 2 || 2+int(binary.BigEndian.Uint16(b)) > len(b) {
		return nil, ErrShort
	}
	return b[2 : 2+int(binary.BigEndian.Uint16(b))], nil
}

// Ping is a client-to-ingress liveness probe: a zero egress address followed by filler the size of a small
// cell, so it looks like any other packet. The ingress answers on the same circuit.
func Ping() []byte {
	b := make([]byte, addrSize+Overhead+Cells[0])
	rand.Read(b[addrSize:])
	return b
}

// Pong is the ingress's answer body to a Ping: random bytes the size of a small data reply.
func Pong() []byte {
	b := make([]byte, Overhead+Cells[0])
	rand.Read(b)
	return b
}

// IsPing reports whether an ingress-layer body is a Ping.
func IsPing(body []byte) bool {
	if len(body) < addrSize {
		return false
	}
	a := getAddr(body)
	return a.Port() == 0 && a.Addr().IsUnspecified()
}

// Route is the ingress layer's plaintext: the egress address, then the egress layer packet as is.
func Route(egress netip.AddrPort, inner []byte) []byte {
	b := make([]byte, addrSize+len(inner))
	putAddr(b, egress)
	copy(b[addrSize:], inner)
	return b
}

func Unroute(b []byte) (netip.AddrPort, []byte, error) {
	if len(b) < addrSize+Overhead {
		return netip.AddrPort{}, nil, ErrShort
	}
	return getAddr(b), b[addrSize:], nil
}

const addrSize = 18 // IPv6 or IPv4-mapped address + port

func putAddr(b []byte, a netip.AddrPort) {
	ip := a.Addr().As16()
	copy(b, ip[:])
	binary.BigEndian.PutUint16(b[16:], a.Port())
}

func getAddr(b []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[:16])).Unmap(), binary.BigEndian.Uint16(b[16:]))
}

// LoadOrCreateKey reads a hex X25519 private key, creating it (mode 0600) when the file is missing.
func LoadOrCreateKey(path string) (*ecdh.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil {
			return nil, err
		}
		return ecdh.X25519().NewPrivateKey(raw)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return k, os.WriteFile(path, []byte(hex.EncodeToString(k.Bytes())+"\n"), 0o600)
}

func PublicHex(k *ecdh.PrivateKey) string { return hex.EncodeToString(k.PublicKey().Bytes()) }

func ParsePublic(s string) (*ecdh.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPublicKey(raw)
}
