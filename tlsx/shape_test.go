package tlsx

// The "TLS inside TLS" test. A censor's monitor (Xue et al., USENIX Security 2024, §6.2, §7.2) sees the
// outer TLS records of a connection, drops the outer handshake and looks at the first Wo = 25 records:
// signed sizes mapped to 4 groups (1-160, 161-600, 601-1210, 1211+), their 3-grams, and the sizes of the
// first 3 bursts (same-direction runs). We capture exactly that for
//   (i)  our tunnel carrying an inner TLS 1.3 handshake and one HTTPS request, packet sizes as on the
//        real client link (cell + overhead + 0..63 random bytes, SPEC.md), after the link's ping, and
//   (ii) plain HTTPS browsing (HTTP/1.1 and HTTP/2) to a local server,
// train a logistic classifier on half of the flows and report accuracy on the other half, before
// (no cover) and after (the cover shape, tlsx.go). The cover shapes were recorded
// from earlier browsing flows (cover_shapes.json); the flows here are new ones.
//
// shortcut: loopback has no real RTT, so bursts are cut by direction only (the paper also uses
// inter-arrival < 3 RTT) and record sizes stand in for TCP payload sizes; a capture on a real network is
// the upgrade.

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/viperfoundation/viper-proxy/wire"
)

type rec struct{ dir, n int } // dir +1 client to server, -1 back; n = record length with its 5-byte header

// monitor is an on-path TCP relay that logs every TLS record in both directions, in arrival order.
// delay > 0 holds each record that long before forwarding it (a one-way network delay).
func monitor(t *testing.T, target string, delay time.Duration) (addr string, take func() []rec) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var log []rec
	pump := func(dst, src net.Conn, dir int) {
		type timed struct {
			at time.Time
			b  []byte
		}
		out := make(chan timed, 4096)
		go func() { // delivers each record at its due time, so a burst keeps its spacing
			defer dst.Close()
			for m := range out {
				time.Sleep(time.Until(m.at))
				if _, err := dst.Write(m.b); err != nil {
					return
				}
			}
		}()
		defer close(out)
		var h [5]byte
		for {
			if _, err := io.ReadFull(src, h[:]); err != nil {
				return
			}
			body := make([]byte, binary.BigEndian.Uint16(h[3:]))
			if _, err := io.ReadFull(src, body); err != nil {
				return
			}
			r := rec{dir, 5 + len(body)}
			if h[0] != 0x17 {
				r.n = -r.n // mark non-application records
			}
			mu.Lock()
			log = append(log, r)
			mu.Unlock()
			out <- timed{time.Now().Add(delay), append(h[:], body...)}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			go pump(up, c, +1)
			go pump(c, up, -1)
		}
	}()
	return ln.Addr().String(), func() []rec {
		time.Sleep(20*time.Millisecond + 2*delay)
		mu.Lock()
		defer mu.Unlock()
		r := log
		log = nil
		return r
	}
}

// afterHandshake drops the outer handshake: everything up to the client's Finished, the first client
// application-data record that follows one from the server.
func afterHandshake(rs []rec) []rec {
	server := false
	for i, r := range rs {
		if r.n > 0 && r.dir < 0 {
			server = true
		}
		if r.n > 0 && r.dir > 0 && server {
			return rs[i+1:]
		}
	}
	return nil
}

// innerHandshake runs a real TLS 1.3 handshake and one GET with a body of n bytes in memory and returns
// the writes each side made, in order: what a tunnel carries for one new HTTPS connection.
func innerHandshake(t *testing.T, cert tls.Certificate, n int) []rec {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // not net.Pipe: unbuffered writes deadlock TLS 1.3 tickets
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var log []rec
	rc := func(c net.Conn, dir int) net.Conn {
		return &recConn{c, func(k int) { mu.Lock(); log = append(log, rec{dir, k}); mu.Unlock() }}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s := tls.Server(rc(b, -1), &tls.Config{Certificates: []tls.Certificate{cert}})
		buf := make([]byte, 4096)
		k, _ := s.Read(buf)
		if bytes.HasPrefix(buf[:k], []byte("GET")) {
			s.Write(append([]byte("HTTP/1.1 200 OK\r\nContent-Length: "+strconv.Itoa(n)+"\r\n\r\n"), make([]byte, n)...))
		}
	}()
	c := tls.Client(rc(a, +1), &tls.Config{InsecureSkipVerify: true, ServerName: "site.example"})
	path := make([]byte, 5+mrand.IntN(60))
	for i := range path {
		path[i] = 'a' + byte(mrand.IntN(26))
	}
	fmt.Fprintf(c, "GET /%s HTTP/1.1\r\nHost: site.example\r\n\r\n", path)
	buf := make([]byte, 64<<10)
	got := 0
	for got < n+30 {
		k, err := c.Read(buf)
		if err != nil {
			break
		}
		got += k
	}
	c.Close()
	b.Close()
	<-done
	mu.Lock()
	defer mu.Unlock()
	return log
}

type recConn struct {
	net.Conn
	f func(int)
}

func (r *recConn) Write(p []byte) (int, error) { r.f(len(p)); return r.Conn.Write(p) }

// linkSize is the size of one client-link packet carrying k bytes of inner data (SPEC.md: cell + 132 + pad
// up, cell + 114 + pad down).
func linkSize(dir, k int) int {
	cell := 0
	for _, c := range wire.Cells {
		if 21+k <= c {
			cell = c
			break
		}
	}
	over := 114
	if dir > 0 {
		over = 132
	}
	return cell + over + mrand.IntN(wire.MaxPad+1)
}

var innerCert = sync.OnceValue(func() tls.Certificate {
	l := &Listener{name: "site.example"}
	l.priv, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c, _ := l.cert(make([]byte, 32))
	return c
})

// tunnelFlow dials our transport through the monitor and carries ping, pong and one inner handshake.
func tunnelFlow(t *testing.T) []rec {
	cov := cover(t)
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	l, err := Listen("127.0.0.1:0", k, cov.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr, take := monitor(t, l.LocalAddr().String(), 0)
	c, err := Client{Key: k.PublicKey(), ServerName: "www.example.com"}.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var from net.Addr
	buf := make([]byte, 65535)
	send := func(dir, size int) {
		p := make([]byte, size)
		if dir > 0 {
			c.Write(p)
			_, from, _ = l.ReadFrom(buf)
		} else {
			l.WriteTo(p, from)
			c.Read(buf)
		}
	}
	send(+1, 388+mrand.IntN(64)) // ping
	send(-1, 370+mrand.IntN(64)) // pong
	for _, w := range innerHandshake(t, innerCert(), 300+mrand.IntN(40000)) {
		for left := w.n; left > 0; left -= wire.MaxPayload {
			send(w.dir, linkSize(w.dir, min(left, wire.MaxPayload)))
		}
	}
	return afterHandshake(take())
}

// browseFlow fetches a few resources of web-like sizes over one HTTPS connection (h2 or HTTP/1.1).
func browseFlow(t *testing.T, h2 bool) []rec {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		w.Write(make([]byte, n))
	}))
	s.EnableHTTP2 = h2
	s.StartTLS()
	defer s.Close()
	addr, take := monitor(t, s.Listener.Addr().String(), 0)
	tr := s.Client().Transport.(*http.Transport).Clone()
	tr.DialContext = func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", addr) }
	tr.ForceAttemptHTTP2 = h2
	hc := &http.Client{Transport: tr}
	for i := 0; i < 5+mrand.IntN(10); i++ {
		n := int(math.Exp(5 + 6*mrand.Float64())) // 150 B .. 60 KB, log-uniform
		r, err := hc.Get(s.URL + "/res" + strconv.Itoa(i) + "?n=" + strconv.Itoa(n))
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, r.Body)
		r.Body.Close()
	}
	tr.CloseIdleConnections()
	return afterHandshake(take())
}

// Features as in the paper: 3-grams of the size groups of the first Wo records, the first 3 bursts, and
// the number of direction changes (round trips) in the window.
var wo = 25

func group(r rec) int {
	n, g := r.n, 0
	if n < 0 {
		n = -n
	}
	switch {
	case n > 1210:
		g = 3
	case n > 600:
		g = 2
	case n > 160:
		g = 1
	}
	if r.dir < 0 {
		g += 4
	}
	return g
}

func features(rs []rec) []float64 {
	rs = rs[:min(len(rs), wo)]
	f := make([]float64, 512+4)
	for i := 0; i+2 < len(rs); i++ {
		f[group(rs[i])*64+group(rs[i+1])*8+group(rs[i+2])] += 1 / float64(wo)
	}
	b, turns := 0, 0
	for i, r := range rs {
		if i > 0 && r.dir != rs[i-1].dir {
			b++
			turns++
		}
		n := r.n
		if n < 0 {
			n = -n
		}
		if b < 3 {
			f[512+b] += float64(r.dir*n) / 16384
		}
	}
	f[515] = float64(turns) / float64(wo)
	return f
}

func firstBurst(rs []rec) int {
	s := 0
	for _, r := range rs {
		if r.dir != rs[0].dir {
			break
		}
		s += r.n
	}
	return s
}

// logistic regression with L2, plain gradient descent.
func train(x [][]float64, y []float64) []float64 {
	w := make([]float64, len(x[0])+1)
	for it := 0; it < 3000; it++ {
		g := make([]float64, len(w))
		for i, xi := range x {
			e := predict(w, xi) - y[i]
			for j, v := range xi {
				g[j] += e * v
			}
			g[len(w)-1] += e
		}
		for j := range w {
			w[j] -= 0.5 * (g[j]/float64(len(x)) + 1e-4*w[j])
		}
	}
	return w
}

func predict(w, x []float64) float64 {
	z := w[len(w)-1]
	for j, v := range x {
		z += w[j] * v
	}
	return 1 / (1 + math.Exp(-z))
}

// separability collects n flows of each kind and returns held-out accuracy and how many flows of each
// kind pass the paper's cheap pre-filter "first burst < 300 bytes" (§8, Fig. 8).
func separability(t *testing.T, n int) (acc float64, smallTunnel, smallBrowse int) {
	var x [][]float64
	var y []float64
	for i := 0; i < n; i++ {
		tf, bf := tunnelFlow(t), browseFlow(t, i%2 == 0)
		if len(tf) < 3 || len(bf) < 3 {
			t.Fatalf("too few records: tunnel %d, browse %d", len(tf), len(bf))
		}
		if firstBurst(tf) < 300 {
			smallTunnel++
		}
		if firstBurst(bf) < 300 {
			smallBrowse++
		}
		x = append(x, features(tf), features(bf))
		y = append(y, 1, 0)
	}
	half := len(x) / 2
	w := train(x[:half], y[:half])
	ok := 0
	for i := half; i < len(x); i++ {
		if (predict(w, x[i]) > 0.5) == (y[i] == 1) {
			ok++
		}
	}
	return float64(ok) / float64(len(x)-half), smallTunnel, smallBrowse
}

func withShaping(on bool, f func()) {
	cs := CoverShapes
	defer func() { CoverShapes = cs }()
	if !on {
		CoverShapes = nil
	}
	f()
}

// TestRecordCoverShapes rewrites cover_shapes.json from fresh browsing flows: RECORD_SHAPES=64 go test
// -run RecordCoverShapes. The classifier test then uses other, new flows.
func TestRecordCoverShapes(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("RECORD_SHAPES"))
	if n == 0 {
		t.Skip("set RECORD_SHAPES=n to record")
	}
	var shapes [][]int
	for i := 0; i < n; i++ {
		rs := browseFlow(t, i%2 == 0)
		for len(rs) > 0 && rs[0].dir < 0 { // the server's session tickets: our ingress sends its own
			rs = rs[1:]
		}
		var sh []int
		for _, r := range rs[:min(len(rs), wo)] {
			sh = append(sh, r.dir*max(r.n, -r.n))
		}
		shapes = append(shapes, sh)
	}
	b, _ := json.Marshal(shapes)
	if err := os.WriteFile("cover_shapes.json", append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTLSInTLSShaping(t *testing.T) {
	if testing.Short() {
		t.Skip("about 15 s")
	}
	n := 80
	if s := os.Getenv("SHAPE_N"); s != "" {
		n, _ = strconv.Atoi(s)
	}
	var before, after float64
	withShaping(false, func() {
		var st, sb int
		before, st, sb = separability(t, n)
		t.Logf("before: held-out accuracy %.2f; first burst < 300 B: tunnel %d/%d, browsing %d/%d", before, st, n, sb, n)
	})
	withShaping(true, func() {
		var st, sb int
		after, st, sb = separability(t, n)
		t.Logf("after:  held-out accuracy %.2f; first burst < 300 B: tunnel %d/%d, browsing %d/%d", after, st, n, sb, n)
	})
	withShaping(true, func() {
		wo = 50 // a censor who adapts by looking further than the paper's window
		defer func() { wo = 25 }()
		acc, _, _ := separability(t, n)
		t.Logf("after, censor window 50 records (not asserted): held-out accuracy %.2f", acc)
	})
	if before < 0.9 {
		t.Errorf("the unshaped tunnel should be easy to tell from browsing (the paper's result), got %.2f", before)
	}
	if after > 0.8 {
		t.Errorf("shaped tunnel still separable: held-out accuracy %.2f", after)
	}
}

// TestCoverOverhead measures what the cover costs per connection: time from Dial to the answer of the
// first packet, and TCP bytes until then, without and with the cover, on loopback with a simulated
// one-way delay (log only: SHAPE_OVERHEAD=1 go test -run CoverOverhead -v).
func TestCoverOverhead(t *testing.T) {
	if os.Getenv("SHAPE_OVERHEAD") == "" {
		t.Skip("set SHAPE_OVERHEAD=1")
	}
	for _, d := range []time.Duration{0, 25 * time.Millisecond} {
		for _, on := range []bool{false, true} {
			withShaping(on, func() {
				var times []time.Duration
				var bytes int64
				const n = 30
				for range n {
					cov := cover(t)
					k, _ := ecdh.X25519().GenerateKey(rand.Reader)
					l, err := Listen("127.0.0.1:0", k, cov.Listener.Addr().String())
					if err != nil {
						t.Fatal(err)
					}
					addr, _ := monitor(t, l.LocalAddr().String(), d)
					in0, out0 := TCPIn.Load(), TCPOut.Load()
					start := time.Now()
					c, err := Client{Key: k.PublicKey(), ServerName: "www.example.com"}.Dial(addr)
					if err != nil {
						t.Fatal(err)
					}
					c.Write(make([]byte, 400)) // the link's ping
					buf := make([]byte, 65535)
					_, from, _ := l.ReadFrom(buf)
					l.WriteTo(make([]byte, 380), from)
					c.Read(buf)
					times = append(times, time.Since(start))
					bytes += TCPIn.Load() - in0 + TCPOut.Load() - out0
					c.Close()
					l.Close()
				}
				sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
				t.Logf("one-way delay %v, cover %v: first answer median %v, TCP bytes per connection %d",
					d, on, times[n/2].Round(100*time.Microsecond), bytes/n)
			})
		}
	}
}
