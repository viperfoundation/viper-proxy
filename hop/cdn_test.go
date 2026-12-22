package hop_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/viperfoundation/viper-proxy/cdn"
	"github.com/viperfoundation/viper-proxy/client"
)

// silentTCP accepts and never answers, like DPI that drops a flow after its ClientHello.
func silentTCP(t *testing.T) string {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	return ln.Addr().String()
}

// gate forwards UDP to target until Block is set, then drops everything both ways: a network that starts
// (or stops) dropping UDP mid-session.
type gate struct {
	addr    string
	blocked atomic.Bool
}

func udpGate(t *testing.T, target string) *gate {
	pc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	ta, _ := net.ResolveUDPAddr("udp", target)
	up, _ := net.DialUDP("udp", nil, ta)
	t.Cleanup(func() { pc.Close(); up.Close() })
	g := &gate{addr: pc.LocalAddr().String()}
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFromUDP(b)
			if err != nil {
				return
			}
			if !g.blocked.Load() {
				client.Store(from)
				up.Write(b[:n])
			}
		}
	}()
	go func() {
		b := make([]byte, 65536)
		for {
			n, err := up.Read(b)
			if err != nil {
				return
			}
			if to := client.Load(); to != nil && !g.blocked.Load() {
				pc.WriteToUDP(b[:n], to)
			}
		}
	}()
	return g
}

func waitLink(t *testing.T, c *client.Conn, prefix string, within time.Duration) time.Duration {
	t.Helper()
	t0 := time.Now()
	for time.Since(t0) < within {
		if strings.HasPrefix(c.Link(), prefix) {
			return time.Since(t0)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("link still %q after %v, want %s", c.Link(), within, prefix)
	return 0
}

func TestCDNWhenUDPAndTLSBlocked(t *testing.T) {
	n := start(t, false)
	ing, ca := ingressAll(t, n)
	ing.UDP, ing.TLS = blackhole(t), silentTCP(t)
	s := newSite(t)
	t0 := time.Now()
	c, err := client.Dial(client.Config{Ingresses: []client.Ingress{ing}, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey,
		CDNRoots: ca, ProbeTimeout: 1 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	took := time.Since(t0)
	t.Logf("udp+tls blocked: cdn chosen in %v", took)
	if !strings.HasPrefix(c.Via, "cdn https://") || took > 3*time.Second {
		t.Fatalf("via %q after %v", c.Via, took)
	}
	for i := 0; i < 3; i++ {
		roundTrip(t, c, s.pc.LocalAddr().(*net.UDPAddr), "over cdn")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Resolve(ctx, "known.ton"); err != nil {
		t.Fatal("resolve over cdn:", err)
	}
}

// A prober that does not know the secret path, or knows it but does not upgrade, sees only the website.
func TestCDNWrongSecretGetsDecoy(t *testing.T) {
	n := start(t, false)
	ing, ca := ingressAll(t, n)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	base := strings.TrimSuffix(ing.CDN, secretPath)
	for _, path := range []string{"/", "/index.html", secretPath[:len(secretPath)-1] + "x", secretPath} {
		resp, err := hc.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(b), "decoy site") {
			t.Fatalf("GET %s: %d %q", path, resp.StatusCode, b)
		}
	}
	// a real WebSocket upgrade on a wrong path: the site, not a tunnel
	if _, err := (cdn.Client{Roots: roots}).Dial(base + "/assets/guess"); err == nil || !strings.Contains(err.Error(), "200") {
		t.Fatalf("wrong secret: %v", err)
	}
	// and the right path does upgrade
	conn, err := (cdn.Client{Roots: roots}).Dial(ing.CDN)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	// a front with another certificate (a man in the middle) is refused
	if _, err := (cdn.Client{}).Dial(ing.CDN); err == nil {
		t.Fatal("untrusted front accepted")
	}
}

func TestMidSessionUDPDeathReselects(t *testing.T) {
	n := start(t, false)
	ing, ca := ingressAll(t, n)
	g := udpGate(t, ing.UDP)
	ing.UDP = g.addr
	s := newSite(t)
	c, err := client.Dial(client.Config{Ingresses: []client.Ingress{ing}, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey,
		CDNRoots: ca, ProbeTimeout: 400 * time.Millisecond, HealthEvery: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !strings.HasPrefix(c.Link(), "udp ") {
		t.Fatalf("via %q", c.Link())
	}
	dst := s.pc.LocalAddr().(*net.UDPAddr)
	roundTrip(t, c, dst, "before")
	g.blocked.Store(true)
	took := waitLink(t, c, "tls ", 5*time.Second)
	t.Logf("udp died mid-session: tls in use after %v", took)
	roundTrip(t, c, dst, "after") // same circuit, same ingress, new link
}

// A link that worked once is tried again later: after UDP comes back, the client leaves TLS for UDP.
func TestReprobeReturnsToUDP(t *testing.T) {
	n := start(t, false)
	ing, ca := ingressAll(t, n)
	g := udpGate(t, ing.UDP)
	g.blocked.Store(true)
	ing.UDP = g.addr
	s := newSite(t)
	c, err := client.Dial(client.Config{Ingresses: []client.Ingress{ing}, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey,
		CDNRoots: ca, ProbeTimeout: 400 * time.Millisecond, Reprobe: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !strings.HasPrefix(c.Link(), "tls ") {
		t.Fatalf("via %q", c.Link())
	}
	g.blocked.Store(false)
	waitLink(t, c, "udp ", 5*time.Second)
	roundTrip(t, c, s.pc.LocalAddr().(*net.UDPAddr), "back on udp")
}

// The mode that worked on a network is tried first there next time; the memory holds a hash, not the id.
func TestModeRememberedPerNetwork(t *testing.T) {
	n := start(t, false)
	ing, ca := ingressAll(t, n)
	ing.UDP = blackhole(t)
	file := filepath.Join(t.TempDir(), "modes.json")
	dial := func(network string) time.Duration {
		t0 := time.Now()
		c, err := client.Dial(client.Config{Ingresses: []client.Ingress{ing}, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey,
			CDNRoots: ca, ProbeTimeout: 2 * time.Second, Stagger: time.Second, Network: network, ModeFile: file})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if !strings.HasPrefix(c.Via, "tls ") {
			t.Fatalf("via %q", c.Via)
		}
		return time.Since(t0)
	}
	id := time.Now().String() // the memory lives for the process: fresh network ids per run (-count)
	first, again, other := dial("wifi-A"+id), dial("wifi-A"+id), dial("lte-B"+id)
	t.Logf("first %v, same network %v, new network %v", first, again, other)
	if first < time.Second || again > 500*time.Millisecond || other < time.Second {
		t.Fatal("remembered mode not tried first")
	}
	b, _ := os.ReadFile(file)
	if strings.Contains(string(b), "wifi-A") || !strings.Contains(string(b), `"tls"`) {
		t.Fatalf("mode file %s", b)
	}
}

// A signed list with no usable ingress must fail, never fall back to 1-hop (the egress would see the client).
func TestEmptyListNeverGoesDirect(t *testing.T) {
	n := start(t, false)
	b, pub, _ := signed(t, client.List{Expires: time.Now().Add(time.Hour)})
	if c, err := client.Dial(client.Config{SignedList: b, ListKey: pub, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey}); err == nil {
		c.Close()
		t.Fatalf("dialled %q with an empty list", c.Via)
	}
	// No ingress at all (a config that lost its ingress field) is refused the same way.
	if c, err := client.Dial(client.Config{Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey}); err == nil {
		c.Close()
		t.Fatalf("dialled %q with no ingress", c.Via)
	}
}

// vp-probe's measurement: blocked UDP is reported as a kind with no address, working links with a full burst.
func TestMeasureLinks(t *testing.T) {
	n := start(t, false)
	ing, ca := ingressAll(t, n)
	ing.UDP = blackhole(t)
	rs, err := client.MeasureLinks(client.Config{Ingresses: []client.Ingress{ing}, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey,
		CDNRoots: ca, ProbeTimeout: 400 * time.Millisecond}, 32)
	if err != nil || len(rs) != 3 {
		t.Fatal(rs, err)
	}
	for _, r := range rs {
		t.Logf("%+v", r)
		if r.Mode == "udp" {
			if r.OK || r.Err != "no answer" {
				t.Fatalf("udp: %+v", r)
			}
		} else if !r.OK || r.Got != 32 || r.DownKbps == 0 {
			t.Fatalf("%s: %+v", r.Mode, r)
		}
	}
}
