// Package tlsx is the TLS look-alike transport between client and ingress, for networks that block or
// throttle unknown UDP.
//
// On the wire it is a TLS 1.3 connection to port 443 with a current Safari or Chrome ClientHello (uTLS) and
// the SNI of a real "cover" site. The client proves it knows the ingress key inside the ClientHello's legacy session_id, which
// is 32 random-looking bytes in every Safari hello. A connection that does not prove it (a censor's probe, a
// replayed hello, a scanner) is spliced byte for byte to the real cover site, so the prober talks to that
// site and sees its real certificate and pages. Idea: Xray REALITY (its public docs, not its MPL-2.0 code).
//
// TLS here is camouflage, not the security layer: the Viper Proxy layers inside are end to end with the
// hops, so a man in the middle of this TLS learns nothing more than an observer of UDP would.
package tlsx

import (
	"bufio"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

// authKey is derived from the ingress's public key: whoever has the client config can authenticate, nobody
// else (a scanner without the config gets the cover site).
func authKey(pub []byte) []byte {
	k, _ := hkdf.Key(sha256.New, pub, nil, "viper-proxy tls auth v1", 32)
	return k
}

func mac(k []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, k)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func minute(t time.Time) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(t.Unix()/60))
}

// sessionID = nonce[16] || HMAC(k, random || nonce || minute)[:16]. Looks random; valid for about 3 minutes.
func sessionID(k, random []byte, now time.Time) []byte {
	n := make([]byte, 16)
	rand.Read(n)
	return append(n, mac(k, random, n, minute(now))[:16]...)
}

func certSerial(k, random []byte) []byte { return mac(k, []byte("server"), random)[:16] }

// Client is a client.Transport: Dial opens TCP, does the disguised handshake and returns a packet conn.
type Client struct {
	Key        *ecdh.PublicKey // the ingress's X25519 key, as in the client config
	ServerName string          // the cover site's name, sent as SNI
}

func (c Client) Dial(addr string) (net.Conn, error) {
	tcp, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}
	k := authKey(c.Key.Bytes())
	var random []byte
	cfg := &utls.Config{
		ServerName:         c.ServerName,
		InsecureSkipVerify: true, // the cover's real CA chain is not ours; we check our own proof below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("tlsx: no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil || !hmac.Equal(cert.SerialNumber.FillBytes(make([]byte, 16)), certSerial(k, random)) {
				return errors.New("tlsx: not our ingress (cover site or a man in the middle)")
			}
			return nil
		},
	}
	uc := utls.UClient(countConn{tcp}, cfg, Hello())
	if err := uc.BuildHandshakeState(); err != nil {
		tcp.Close()
		return nil, err
	}
	hello := uc.HandshakeState.Hello
	if len(hello.SessionId) != 32 || len(hello.Raw) < 39+32 {
		tcp.Close()
		return nil, errors.New("tlsx: fingerprint without a 32-byte session id")
	}
	random = hello.Random
	sid := sessionID(k, random, time.Now())
	copy(hello.SessionId, sid)
	copy(hello.Raw[39:], sid) // 1 type + 3 length + 2 version + 32 random + 1 session id length
	tcp.SetDeadline(time.Now().Add(15 * time.Second))
	if err := uc.Handshake(); err != nil {
		tcp.Close()
		return nil, err
	}
	fc := newFrameConn(uc)
	if err := fc.coverClient(); err != nil {
		tcp.Close()
		return nil, err
	}
	tcp.SetDeadline(time.Time{})
	return fc, nil
}

// Hello is the browser whose ClientHello the client sends: Safari 26.3 on Apple systems (the iOS and macOS
// apps), Chrome elsewhere. uTLS has no iOS preset newer than iOS 14; Safari 26.3's hello was captured on
// macOS.
func Hello() utls.ClientHelloID {
	if runtime.GOOS == "ios" || runtime.GOOS == "darwin" {
		return utls.HelloSafari_26_3
	}
	return utls.HelloChrome_Auto
}

// TCPOut and TCPIn count client-side TCP bytes (TLS records included), for the overhead measurement.
var TCPOut, TCPIn atomic.Int64

type countConn struct{ net.Conn }

func (c countConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	TCPIn.Add(int64(n))
	return n, err
}

func (c countConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	TCPOut.Add(int64(n))
	return n, err
}

// frameConn carries whole packets over a stream: dlen[2] || plen[2] || packet[dlen] || zero[plen].
// dlen = 0 is a cover frame (padding only, see coverClient).
type frameConn struct {
	net.Conn
	r  *bufio.Reader
	wm sync.Mutex
}

func newFrameConn(c net.Conn) *frameConn { return &frameConn{Conn: c, r: bufio.NewReader(c)} }

// readFrame reads one frame's data into p and skips its padding; n = 0 is a cover frame.
func (f *frameConn) readFrame(p []byte) (int, error) {
	n, _, err := f.readCover(p, false)
	return n, err
}

// readCover is readFrame that can also return the padding.
func (f *frameConn) readCover(p []byte, keepPad bool) (n int, padding []byte, err error) {
	var h [4]byte
	if _, err = io.ReadFull(f.r, h[:]); err != nil {
		return 0, nil, err
	}
	n, pad := int(binary.BigEndian.Uint16(h[:])), int(binary.BigEndian.Uint16(h[2:]))
	if n > len(p) {
		return 0, nil, errors.New("tlsx: packet larger than buffer")
	}
	if _, err = io.ReadFull(f.r, p[:n]); err != nil {
		return 0, nil, err
	}
	if keepPad {
		padding = make([]byte, pad)
		_, err = io.ReadFull(f.r, padding)
	} else {
		_, err = f.r.Discard(pad)
	}
	return n, padding, err
}

// Read returns the next packet, skipping cover frames.
func (f *frameConn) Read(p []byte) (int, error) {
	for {
		n, err := f.readFrame(p)
		if n > 0 || err != nil {
			return n, err
		}
	}
}

func (f *frameConn) Write(p []byte) (int, error) {
	if len(p) == 0 || len(p) > 65535 {
		return 0, errors.New("tlsx: bad packet size")
	}
	if err := f.writeFrame(p, 0); err != nil {
		return 0, err
	}
	return len(p), nil
}

// writeFrame writes p and pad bytes of padding that start with prefix (zeros after it).
func (f *frameConn) writeFrame(p []byte, pad int, prefix ...byte) error {
	pad = min(pad, 65535)
	b := make([]byte, 4, 4+len(p)+pad)
	binary.BigEndian.PutUint16(b, uint16(len(p)))
	binary.BigEndian.PutUint16(b[2:], uint16(pad))
	b = append(append(b, p...), make([]byte, pad)...)
	copy(b[4+len(p):], prefix)
	f.wm.Lock()
	defer f.wm.Unlock()
	_, err := f.Conn.Write(b)
	return err
}

// Cover shape, against "TLS inside TLS" detection (Xue et al., USENIX Security 2024; SPEC.md). A censor's
// classifier looks at the sizes, directions and bursts of the first records after the outer handshake (the
// paper uses 25). There a tunnel shows the inner handshake: a large first client burst, extra round trips.
// So before any packet is sent, the two sides replay the record shape of a recorded HTTPS connection with
// cover frames, and real packets wait until it ends (the paper's §8 proposal: a scheduler that sends dummy
// data and holds real data; our own design). Padding real records alone was measured not to help (SPEC.md).
//
// A shape is the signed sizes of the first records of a real connection after its handshake (+ client to
// server, - back). The client picks one at random and sends it to the ingress inside its first cover frame
// (encrypted, in the padding): count[1] || size[2] (int16) each; then both sides walk it.

//go:embed cover_shapes.json
var coverShapesJSON []byte

// CoverShapes is the shape library; nil turns the cover off. shortcut: the built-in shapes are recorded
// from Go's own HTTP/1.1 and HTTP/2 client and server on loopback (TestRecordCoverShapes), not from
// browsers on real networks; replace them with real captures before relying on this.
var CoverShapes = func() (s [][]int) {
	if err := json.Unmarshal(coverShapesJSON, &s); err != nil {
		panic(err)
	}
	return s
}()

const recOverhead = 5 + 17 + 4 // TLS 1.3 record header, type and tag; frame header

// jitter only downwards: a record grown past the size the recorded server could send would be split in two
func coverPad(size int) int { return max(0, size-recOverhead-mrand.IntN(9)) }

func (f *frameConn) coverClient() error {
	if len(CoverShapes) == 0 {
		return nil
	}
	shape := CoverShapes[mrand.IntN(len(CoverShapes))]
	if len(shape) == 0 || shape[0] < 0 {
		return errors.New("tlsx: a cover shape must start with a client record")
	}
	// the shape travels in the first record's padding, so it is cut to what fits there
	shape = shape[:min(len(shape), 255, (coverPad(shape[0])-1)/2)]
	enc := []byte{byte(len(shape))}
	for _, v := range shape {
		enc = binary.BigEndian.AppendUint16(enc, uint16(int16(v)))
	}
	for i, v := range shape {
		var err error
		switch {
		case i == 0:
			pad := max(len(enc), coverPad(v))
			err = f.writeFrame(nil, pad, enc...)
		case v > 0:
			err = f.writeFrame(nil, coverPad(v))
		default:
			var n int
			if n, err = f.readFrame(nil); n != 0 {
				err = errors.New("tlsx: data inside the cover")
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// coverServer follows the client's shape: after the client's last record of each run, it writes its own
// run. It returns the first real packet (read into p).
func (f *frameConn) coverServer(p []byte) (int, error) {
	var shape []int
	pos := 0
	for {
		n, padding, err := f.readCover(p, shape == nil)
		if n > 0 || err != nil {
			return n, err
		}
		if shape == nil {
			if len(padding) == 0 || len(padding) < 1+2*int(padding[0]) {
				return 0, errors.New("tlsx: bad cover shape")
			}
			for i := range int(padding[0]) {
				shape = append(shape, int(int16(binary.BigEndian.Uint16(padding[1+2*i:]))))
			}
		}
		pos++
		for pos < len(shape) && shape[pos] < 0 {
			if err := f.writeFrame(nil, coverPad(min(-shape[pos], 16406))); err != nil { // at most one full record each
				return 0, err
			}
			pos++
		}
	}
}

// Listener is the ingress side: a net.PacketConn over many TLS connections, for hop.Ingress.AddLink.
type Listener struct {
	ln    net.Listener
	k     []byte
	cover string // host:port of the real site that unauthenticated connections are spliced to
	priv  *ecdsa.PrivateKey
	name  string
	in    chan packetFrom
	done  chan struct{}
	once  sync.Once

	mu    sync.Mutex
	conns map[string]*frameConn
	seen  map[string]time.Time // ClientHello randoms already used (replay)
}

type packetFrom struct {
	b    []byte
	from net.Addr
}

// Listen accepts on addr. key is the ingress's X25519 key; cover is the real site ("www.example.com:443")
// whose name the clients use as SNI.
func Listen(addr string, key *ecdh.PrivateKey, cover string) (*Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	name, _, err := net.SplitHostPort(cover)
	if err != nil {
		ln.Close()
		return nil, err
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	l := &Listener{ln: ln, k: authKey(key.PublicKey().Bytes()), cover: cover, priv: priv, name: name,
		in: make(chan packetFrom, 1024), done: make(chan struct{}), conns: map[string]*frameConn{}, seen: map[string]time.Time{}}
	go l.accept()
	return l, nil
}

func (l *Listener) accept() {
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return
		}
		go l.handle(c)
	}
}

// readHello reads the first TLS record and returns it raw, with the ClientHello random and session id.
func readHello(c net.Conn) (raw, random, sid []byte, err error) {
	var h [5]byte
	if _, err = io.ReadFull(c, h[:]); err != nil {
		return h[:0], nil, nil, err
	}
	raw = h[:]
	n := int(binary.BigEndian.Uint16(h[3:]))
	if h[0] != 0x16 || n > 16384 {
		return raw, nil, nil, errors.New("not a TLS handshake")
	}
	body := make([]byte, n)
	if _, err = io.ReadFull(c, body); err != nil {
		return raw, nil, nil, err
	}
	raw = append(raw, body...)
	if len(body) < 39 || body[0] != 1 || int(body[38]) != 32 || len(body) < 39+32 {
		return raw, nil, nil, errors.New("no 32-byte session id")
	}
	return raw, body[6:38], body[39 : 39+32], nil
}

func (l *Listener) authentic(random, sid []byte, now time.Time) bool {
	ok := false
	for _, d := range []time.Duration{-time.Minute, 0, time.Minute} {
		ok = ok || hmac.Equal(sid[16:], mac(l.k, random, sid[:16], minute(now.Add(d)))[:16])
	}
	if !ok {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for r, t := range l.seen {
		if now.Sub(t) > 5*time.Minute {
			delete(l.seen, r)
		}
	}
	if !l.seen[string(random)].IsZero() {
		return false // a replayed hello goes to the cover site like any other stranger
	}
	l.seen[string(random)] = now
	return true
}

func (l *Listener) handle(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	raw, random, sid, err := readHello(c)
	if err != nil || !l.authentic(random, sid, time.Now()) {
		c.SetReadDeadline(time.Time{})
		l.splice(c, raw)
		return
	}
	cert, err := l.cert(random)
	if err != nil {
		c.Close()
		return
	}
	tc := tls.Server(&prefixConn{Conn: c, prefix: raw}, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		c.Close()
		return
	}
	fc := newFrameConn(tc)
	c.SetReadDeadline(time.Time{})
	key := c.RemoteAddr().String()
	l.mu.Lock()
	l.conns[key] = fc
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.conns, key)
		l.mu.Unlock()
		tc.Close()
	}()
	buf := make([]byte, 65535)
	n, err := fc.coverServer(buf)
	for ; err == nil; n, err = fc.Read(buf) {
		select {
		case l.in <- packetFrom{append([]byte(nil), buf[:n]...), c.RemoteAddr()}:
		case <-l.done:
			return
		}
	}
}

// cert is a throwaway certificate for the cover name whose serial proves to the client that this is us.
func (l *Listener) cert(random []byte) (tls.Certificate, error) {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(certSerial(l.k, random)),
		Subject:      pkix.Name{CommonName: l.name},
		DNSNames:     []string{l.name},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &l.priv.PublicKey, l.priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: l.priv}, nil
}

// splice hands a stranger's connection to the real cover site, including the bytes already read.
func (l *Listener) splice(c net.Conn, already []byte) {
	defer c.Close()
	up, err := net.DialTimeout("tcp", l.cover, 10*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	if _, err := up.Write(already); err != nil {
		return
	}
	go func() { io.Copy(up, c); up.(*net.TCPConn).CloseWrite() }()
	io.Copy(c, up)
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

func (l *Listener) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pk := <-l.in:
		return copy(p, pk.b), pk.from, nil
	case <-l.done:
		return 0, nil, net.ErrClosed
	}
}

func (l *Listener) WriteTo(p []byte, addr net.Addr) (int, error) {
	l.mu.Lock()
	fc := l.conns[addr.String()]
	l.mu.Unlock()
	if fc == nil {
		return 0, errors.New("tlsx: client gone")
	}
	return fc.Write(p)
}

func (l *Listener) Close() error {
	l.once.Do(func() { close(l.done); l.ln.Close() })
	return nil
}

func (l *Listener) LocalAddr() net.Addr              { return l.ln.Addr() }
func (l *Listener) SetDeadline(time.Time) error      { return nil }
func (l *Listener) SetReadDeadline(time.Time) error  { return nil }
func (l *Listener) SetWriteDeadline(time.Time) error { return nil }
