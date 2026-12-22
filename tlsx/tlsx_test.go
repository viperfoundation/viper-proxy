package tlsx

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func cover(t *testing.T) *httptest.Server {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "real cover site")
	}))
	t.Cleanup(s.Close)
	return s
}

func listen(t *testing.T, cov *httptest.Server) (*Listener, *ecdh.PrivateKey) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	l, err := Listen("127.0.0.1:0", k, cov.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, k
}

func TestPacketsBothWays(t *testing.T) {
	l, k := listen(t, cover(t))
	c, err := Client{Key: k.PublicKey(), ServerName: "www.example.com"}.Dial(l.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, n := range []int{1, 300, 1500, 2300} {
		msg := bytes.Repeat([]byte{byte(n)}, n)
		c.Write(msg)
		buf := make([]byte, 65535)
		k, from, err := l.ReadFrom(buf)
		if err != nil || !bytes.Equal(buf[:k], msg) {
			t.Fatalf("server got %d bytes, %v", k, err)
		}
		l.WriteTo(append([]byte("re:"), msg...), from)
		k, err = c.Read(buf)
		if err != nil || !bytes.Equal(buf[:k], append([]byte("re:"), msg...)) {
			t.Fatalf("client got %d bytes, %v", k, err)
		}
	}
}

// Active probing: a TLS client without the key, as a censor would connect, gets the real cover site.
func TestProbeSeesCoverSite(t *testing.T) {
	cov := cover(t)
	l, _ := listen(t, cov)
	pool := cov.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	hc := &http.Client{Transport: &http.Transport{
		DialTLS: func(_, _ string) (net.Conn, error) {
			return tls.Dial("tcp", l.LocalAddr().String(), &tls.Config{RootCAs: pool, ServerName: "example.com"})
		},
	}, Timeout: 5 * time.Second}
	r, err := hc.Get("https://example.com/")
	if err != nil {
		t.Fatal("probe failed to see the cover site:", err)
	}
	b, _ := io.ReadAll(r.Body)
	if string(b) != "real cover site" {
		t.Fatalf("probe got %q", b)
	}
	if !r.TLS.PeerCertificates[0].Equal(cov.Certificate()) {
		t.Fatal("probe did not get the cover site's own certificate")
	}
}

// Garbage and plain HTTP are spliced to the cover too (the cover answers as it would).
func TestNonTLSProbeSpliced(t *testing.T) {
	cov := cover(t)
	l, _ := listen(t, cov)
	c, _ := net.Dial("tcp", l.LocalAddr().String())
	defer c.Close()
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, _ := io.ReadAll(c)
	if !strings.Contains(string(b), "400") { // Go's TLS server answers plain HTTP with "400 Bad Request"
		t.Fatalf("cover did not answer: %q", b)
	}
}

// A replayed ClientHello (same random) is not accepted a second time.
func TestReplayedHelloRefused(t *testing.T) {
	cov := cover(t)
	l, _ := listen(t, cov)
	random := bytes.Repeat([]byte{9}, 32)
	sid := sessionID(l.k, random, time.Now())
	if !l.authentic(random, sid, time.Now()) {
		t.Fatal("fresh hello refused")
	}
	if l.authentic(random, sid, time.Now()) {
		t.Fatal("replayed hello accepted")
	}
	if l.authentic(bytes.Repeat([]byte{8}, 32), sid, time.Now()) {
		t.Fatal("session id accepted with another random")
	}
	r2 := bytes.Repeat([]byte{7}, 32)
	if l.authentic(r2, sessionID(l.k, r2, time.Now().Add(-5*time.Minute)), time.Now()) {
		t.Fatal("stale session id accepted")
	}
}

// The client refuses a server that is not the ingress (here: the cover site itself).
func TestClientRefusesCoverSite(t *testing.T) {
	cov := cover(t)
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := (Client{Key: k.PublicKey(), ServerName: "example.com"}).Dial(cov.Listener.Addr().String()); err == nil {
		t.Fatal("client accepted a server without our proof")
	}
}
