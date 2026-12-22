package tlsx

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	utls "github.com/refraction-networking/utls"
)

// ja4 computes the JA4 fingerprint of a raw ClientHello record (FoxIO JA4 spec, technical_details/JA4.md):
// t | version | d/i | ciphers | extensions | ALPN first+last _ sha256(sorted ciphers)[:12] _
// sha256(sorted extensions without SNI and ALPN "_" signature algorithms in order)[:12]. GREASE ignored.
func ja4(t *testing.T, rec []byte) string {
	b := rec[5:] // record header
	if b[0] != 1 {
		t.Fatal("not a ClientHello")
	}
	b = b[4:] // handshake header
	ver := binary.BigEndian.Uint16(b)
	b = b[2+32:]        // version, random
	b = b[1+int(b[0]):] // session id
	cs := b[2 : 2+int(binary.BigEndian.Uint16(b))]
	b = b[2+len(cs):]
	b = b[1+int(b[0]):] // compression
	ext := b[2 : 2+int(binary.BigEndian.Uint16(b))]
	grease := func(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }
	var ciphers, exts, sigs []string
	for i := 0; i+1 < len(cs); i += 2 {
		if v := binary.BigEndian.Uint16(cs[i:]); !grease(v) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", v))
		}
	}
	sni, alpn, nExt := "i", "00", 0
	for len(ext) >= 4 {
		typ, n := binary.BigEndian.Uint16(ext), int(binary.BigEndian.Uint16(ext[2:]))
		data := ext[4 : 4+n]
		ext = ext[4+n:]
		if grease(typ) {
			continue
		}
		nExt++
		switch typ {
		case 0x0000:
			sni = "d"
			continue
		case 0x0010:
			if l := int(data[2]); l > 0 {
				a := data[3 : 3+l]
				alpn = string([]byte{a[0], a[len(a)-1]})
			}
			continue
		case 0x000d:
			for i := 2; i+1 < len(data); i += 2 {
				sigs = append(sigs, fmt.Sprintf("%04x", binary.BigEndian.Uint16(data[i:])))
			}
		case 0x002b:
			for i := 1; i+1 < len(data); i += 2 {
				if v := binary.BigEndian.Uint16(data[i:]); !grease(v) && v > ver {
					ver = v
				}
			}
		}
		exts = append(exts, fmt.Sprintf("%04x", typ))
	}
	v := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}[ver]
	h := func(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:])[:12] }
	slices.Sort(ciphers)
	slices.Sort(exts)
	c := strings.Join(exts, ",")
	if len(sigs) > 0 {
		c += "_" + strings.Join(sigs, ",")
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", v, sni, min(len(ciphers), 99), min(nExt, 99), alpn,
		h(strings.Join(ciphers, ",")), h(c))
}

// helloOf returns the first record a client sends to a listener.
func helloOf(t *testing.T, dial func(addr string)) []byte {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go dial(ln.Addr().String())
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h := make([]byte, 5)
	io.ReadFull(c, h)
	b := make([]byte, binary.BigEndian.Uint16(h[3:]))
	io.ReadFull(c, b)
	return append(h, b...)
}

// Our ClientHello has the JA4 of the uTLS preset we chose, so the session-id proof changes nothing a
// fingerprint sees; on Apple systems that preset's JA4 is the one this Mac's own TLS stack
// (URLSession, Network.framework) sends: testdata/urlsession-macos26.5.hex, captured on macOS 26.5.1.
func TestJA4MatchesBrowser(t *testing.T) {
	k, _ := ecdh.X25519().GenerateKey(rand.Reader)
	ours := ja4(t, helloOf(t, func(a string) { Client{Key: k.PublicKey(), ServerName: "www.example.com"}.Dial(a) }))
	preset := ja4(t, helloOf(t, func(a string) {
		c, _ := net.Dial("tcp", a)
		if c != nil {
			utls.UClient(c, &utls.Config{ServerName: "www.example.com"}, Hello()).Handshake()
		}
	}))
	t.Logf("ours %s, preset %s %s", ours, Hello().Client, Hello().Version)
	if ours != preset {
		t.Fatalf("our hello %s differs from the preset's %s", ours, preset)
	}
	raw, err := os.ReadFile("testdata/urlsession-macos26.5.hex")
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := hex.DecodeString(strings.TrimSpace(string(raw)))
	apple := ja4(t, ref)
	t.Logf("URLSession on macOS 26.5.1: %s", apple)
	if Hello() == utls.HelloSafari_26_3 && ours != apple {
		t.Fatalf("our hello %s differs from the Apple stack's %s", ours, apple)
	}
}
