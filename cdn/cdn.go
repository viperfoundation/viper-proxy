// Package cdn is the CDN transport between client and ingress, for networks that block both unknown UDP and
// the ingress's own IP: the client talks real HTTPS to a front domain served by a CDN or any reverse proxy,
// and upgrades to a WebSocket on a secret path. The censor sees a browser visiting a site on the CDN's IPs;
// blocking the tunnel means blocking the CDN or the site.
//
// Idea: Tor's WebTunnel (HTTPT-style HTTP Upgrade on a secret path of a real site behind a reverse proxy;
// MIT per pkg.go.dev). No code taken from it.
//
// TLS here is the CDN's real TLS and is camouflage; the Viper Proxy layers inside are the security. The CDN
// sees the front name, the path and packet sizes and timing, never the layers' contents.
package cdn

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/viperfoundation/viper-proxy/tlsx"
)

// Fingerprint is the browser ClientHello the client sends to the front: the same preset as the TLS look-alike
// (tlsx.Hello), so both transports move together.
var Fingerprint = tlsx.Hello()

// UserAgent goes with Fingerprint.
var UserAgent = userAgent()

func userAgent() string {
	if Fingerprint == utls.HelloChrome_Auto {
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	}
	return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.3 Safari/605.1.15"
}

// Client is a client.Transport. Dial takes the entry's URL, https://front.example/secret-path.
type Client struct {
	Roots   *x509.CertPool // the front's CA; nil = the system roots (a real CDN certificate)
	Timeout time.Duration  // whole handshake; 0 = 10 s
}

func (c Client) Dial(raw string) (net.Conn, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("cdn: want https://front/path, got %q", raw)
	}
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(u.Hostname(), "443")
	}
	to := c.Timeout
	if to == 0 {
		to = 10 * time.Second
	}
	tcp, err := net.DialTimeout("tcp", addr, to)
	if err != nil {
		return nil, err
	}
	tcp.SetDeadline(time.Now().Add(to))
	conn, err := c.handshake(tcp, u)
	if err != nil {
		tcp.Close()
		return nil, err
	}
	tcp.SetDeadline(time.Time{})
	return conn, nil
}

func (c Client) handshake(tcp net.Conn, u *url.URL) (net.Conn, error) {
	spec, err := utls.UTLSIdToSpec(Fingerprint)
	if err != nil {
		return nil, err
	}
	// A browser opens a WebSocket on its own HTTP/1.1 connection and offers only http/1.1 there
	// (RFC 8441 WebSocket-over-h2 aside), so the hello differs from the preset only in ALPN.
	for _, e := range spec.Extensions {
		if a, ok := e.(*utls.ALPNExtension); ok {
			a.AlpnProtocols = []string{"http/1.1"}
		}
	}
	uc := utls.UClient(tcp, &utls.Config{ServerName: u.Hostname(), RootCAs: c.Roots}, utls.HelloCustom)
	if err := uc.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	if err := uc.Handshake(); err != nil { // real certificate check: a CDN front has a real certificate
		return nil, err
	}
	var kb [16]byte
	rand.Read(kb[:])
	key := base64.StdEncoding.EncodeToString(kb[:])
	req, _ := http.NewRequest("GET", u.String(), nil)
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Origin", "https://"+u.Host)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")
	if err := req.Write(uc); err != nil {
		return nil, err
	}
	br := bufio.NewReader(uc)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) {
		resp.Body.Close()
		return nil, fmt.Errorf("cdn: front answered %s, not our ingress", resp.Status)
	}
	return &wsConn{Conn: uc, r: br, client: true}, nil
}

// Listener is the ingress side: an http.Handler for the front's origin and a net.PacketConn over all its
// WebSocket clients, for hop.Ingress.AddLink. Every other path, a wrong secret or a request without the
// upgrade gets Decoy, the ordinary website.
type Listener struct {
	Path  string       // the secret path, e.g. "/" + 32 random characters
	Decoy http.Handler // nil = 404, like a site without that page

	ln    net.Listener
	srv   *http.Server
	in    chan packetFrom
	done  chan struct{}
	once  sync.Once
	next  atomic.Int64
	mu    sync.Mutex
	conns map[string]*wsConn
}

type packetFrom struct {
	b    []byte
	from net.Addr
}

// connAddr names one WebSocket. It is a counter, not the peer address: behind a CDN that is the CDN's edge.
type connAddr string

func (connAddr) Network() string  { return "cdn" }
func (a connAddr) String() string { return string(a) }

func NewListener(path string, decoy http.Handler) *Listener {
	return &Listener{Path: path, Decoy: decoy, in: make(chan packetFrom, 1024), done: make(chan struct{}), conns: map[string]*wsConn{}}
}

// Listen serves plain HTTP on addr: the origin behind a CDN or a TLS reverse proxy (nginx, Caddy) on the same host.
func Listen(addr, path string, decoy http.Handler) (*Listener, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	l := NewListener(path, decoy)
	l.ln, l.srv = ln, &http.Server{Handler: l, ReadHeaderTimeout: 10 * time.Second}
	go l.srv.Serve(ln)
	return l, nil
}

func hasToken(h http.Header, name, tok string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), tok) {
				return true
			}
		}
	}
	return false
}

func (l *Listener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	ok := subtle.ConstantTimeCompare([]byte(r.URL.Path), []byte(l.Path)) == 1 && len(l.Path) > 1 &&
		r.Method == http.MethodGet && hasToken(r.Header, "Connection", "upgrade") &&
		hasToken(r.Header, "Upgrade", "websocket") && r.Header.Get("Sec-WebSocket-Version") == "13" && key != ""
	hj, canHijack := w.(http.Hijacker)
	if !ok || !canHijack {
		if l.Decoy == nil {
			http.NotFound(w, r)
		} else {
			l.Decoy.ServeHTTP(w, r)
		}
		return
	}
	c, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acceptKey(key) + "\r\n\r\n")
	if brw.Flush() != nil {
		c.Close()
		return
	}
	c.SetDeadline(time.Time{})
	ws := &wsConn{Conn: c, r: brw.Reader}
	from := connAddr("cdn#" + strconv.FormatInt(l.next.Add(1), 10))
	l.mu.Lock()
	l.conns[string(from)] = ws
	l.mu.Unlock()
	go func() {
		defer func() {
			l.mu.Lock()
			delete(l.conns, string(from))
			l.mu.Unlock()
			c.Close()
		}()
		buf := make([]byte, maxMsg)
		for {
			n, err := ws.Read(buf)
			if err != nil {
				return
			}
			select {
			case l.in <- packetFrom{append([]byte(nil), buf[:n]...), from}:
			case <-l.done:
				return
			}
		}
	}()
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
	ws := l.conns[addr.String()]
	l.mu.Unlock()
	if ws == nil {
		return 0, errors.New("cdn: client gone")
	}
	return ws.Write(p)
}

func (l *Listener) Close() error {
	l.once.Do(func() {
		close(l.done)
		if l.srv != nil {
			l.srv.Close()
		}
		l.mu.Lock()
		for _, ws := range l.conns {
			ws.Close()
		}
		l.mu.Unlock()
	})
	return nil
}

func (l *Listener) LocalAddr() net.Addr {
	if l.ln != nil {
		return l.ln.Addr()
	}
	return connAddr("cdn")
}
func (l *Listener) SetDeadline(time.Time) error      { return nil }
func (l *Listener) SetReadDeadline(time.Time) error  { return nil }
func (l *Listener) SetWriteDeadline(time.Time) error { return nil }
