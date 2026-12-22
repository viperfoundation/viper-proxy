package hop_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/viperfoundation/viper-proxy/cdn"
	"github.com/viperfoundation/viper-proxy/client"
	"github.com/viperfoundation/viper-proxy/hop"
	"github.com/viperfoundation/viper-proxy/tlsx"
	"github.com/viperfoundation/viper-proxy/wire"
)

// ingressAll runs an ingress with a UDP link, a TLS-443-style link and a CDN link behind a local TLS
// reverse proxy (the "CDN"), in front of egress n. It returns the entry and the front's CA as PEM.
func ingressAll(t *testing.T, n net2) (client.Ingress, []byte) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cov := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "cover") }))
	t.Cleanup(cov.Close)
	ik, _ := ecdh.X25519().GenerateKey(rand.Reader)
	in := &hop.Ingress{Key: ik, Egress: map[netip.AddrPort]bool{n.egressAddr: true}}
	ua, err := in.Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl, err := tlsx.Listen("127.0.0.1:0", ik, cov.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	in.AddLink(tl)
	cl, err := cdn.Listen("127.0.0.1:0", secretPath, decoy)
	if err != nil {
		t.Fatal(err)
	}
	in.AddLink(cl)
	go in.Serve(ctx)
	origin, _ := url.Parse("http://" + cl.LocalAddr().String())
	front := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(origin)) // the CDN edge
	t.Cleanup(front.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw})
	return client.Ingress{UDP: ua.String(), TLS: tl.LocalAddr().String(), CDN: front.URL + secretPath,
		Key: wire.PublicHex(ik), Cover: "www.example.com"}, ca
}

const secretPath = "/assets/3f9c1e7a5b2d4c6e8a0b1d3f5e7c9a2b"

var decoy = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "<h1>decoy site</h1>") })

// ingressTLS is ingressAll without the CDN entry.
func ingressTLS(t *testing.T, n net2) client.Ingress {
	ing, _ := ingressAll(t, n)
	ing.CDN = ""
	return ing
}

// blackhole is a UDP port that swallows everything, like a network that drops unknown UDP.
func blackhole(t *testing.T) string {
	pc, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 65536)
		for {
			if _, _, err := pc.ReadFrom(b); err != nil {
				return
			}
		}
	}()
	return pc.LocalAddr().String()
}

func TestTLSFallbackWhenUDPBlocked(t *testing.T) {
	n := start(t, false)
	ing := ingressTLS(t, n)
	ing.UDP = blackhole(t)
	s := newSite(t)
	cfg := client.Config{Ingresses: []client.Ingress{ing}, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey, ProbeTimeout: 400 * time.Millisecond}
	c, err := client.Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !strings.HasPrefix(c.Via, "tls ") { // UDP may still be pending when TLS wins the race, so Tried can be empty
		t.Fatalf("via %q, tried %v", c.Via, c.Tried)
	}
	for i := 0; i < 3; i++ {
		roundTrip(t, c, s.pc.LocalAddr().(*net.UDPAddr), "over tls")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Resolve(ctx, "known.ton"); err != nil {
		t.Fatal("resolve over tls:", err)
	}
}

func TestUDPPreferredWhenOpen(t *testing.T) {
	n := start(t, false)
	ing := ingressTLS(t, n)
	c, err := client.Dial(client.Config{Ingresses: []client.Ingress{ing}, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !strings.HasPrefix(c.Via, "udp ") {
		t.Fatalf("via %q", c.Via)
	}
}

func signed(t *testing.T, l client.List) ([]byte, string, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	b, err := client.SignList(l, priv)
	if err != nil {
		t.Fatal(err)
	}
	return b, hex.EncodeToString(pub), priv
}

// A signed list with blocked ingresses: the client skips them and settles on a working one.
func TestSignedListRotation(t *testing.T) {
	n := start(t, false)
	good := ingressTLS(t, n)
	good.TLS = "" // UDP only, so blocked entries are the only failures
	deadKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	dead := func() client.Ingress {
		return client.Ingress{UDP: blackhole(t), Key: wire.PublicHex(deadKey)}
	}
	l := client.List{Version: 1, Expires: time.Now().Add(time.Hour), Ingresses: []client.Ingress{dead(), good, dead(), dead()}}
	b, pub, _ := signed(t, l)
	seenTried := map[int]bool{}
	for i := 0; i < 12; i++ {
		c, err := client.Dial(client.Config{SignedList: b, ListKey: pub, Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey, ProbeTimeout: 200 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		if c.Via != "udp "+good.UDP {
			t.Fatalf("via %q", c.Via)
		}
		seenTried[len(c.Tried)] = true
		c.Close()
	}
	if len(seenTried) < 2 { // random order: sometimes the good one is first, sometimes not
		t.Fatalf("order never changed: %v", seenTried)
	}
}

func TestSignedListRefusals(t *testing.T) {
	n := start(t, false)
	good := ingressTLS(t, n)
	base := client.Config{Egress: n.cfg.Egress, EgressKey: n.cfg.EgressKey}
	b, pub, priv := signed(t, client.List{Expires: time.Now().Add(time.Hour), Ingresses: []client.Ingress{good}})
	// tampered: swap in another ingress address after signing
	bad := []byte(strings.Replace(string(b), good.UDP, "127.0.0.1:1", 1))
	cfg := base
	cfg.SignedList, cfg.ListKey = bad, pub
	if _, err := client.Dial(cfg); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered list: %v", err)
	}
	// wrong key
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	cfg.SignedList, cfg.ListKey = b, hex.EncodeToString(otherPub)
	if _, err := client.Dial(cfg); err == nil {
		t.Fatal("list accepted under another key")
	}
	// expired
	old, _ := client.SignList(client.List{Expires: time.Now().Add(-time.Minute), Ingresses: []client.Ingress{good}}, priv)
	cfg.SignedList, cfg.ListKey = old, pub
	if _, err := client.Dial(cfg); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired list: %v", err)
	}
}
