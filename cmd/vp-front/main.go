// Command vp-front stands in for a CDN edge on a test machine: TLS on -listen with a fresh self-signed
// certificate, everything reverse-proxied (WebSocket upgrades included) to the ingress's -cdn origin.
// The certificate goes to -ca as PEM; put it in the client config as cdn_roots. Not for production: a
// real deploy uses a CDN or nginx/Caddy with a real certificate.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8444", "TLS address")
	origin := flag.String("origin", "http://127.0.0.1:8080", "the ingress's -cdn origin")
	caOut := flag.String("ca", "front-ca.pem", "where to write the certificate (PEM)")
	flag.Parse()
	u, err := url.Parse(*origin)
	if err != nil {
		log.Fatal(err)
	}
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(*caOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		log.Fatal(err)
	}
	ln, err := tls.Listen("tcp", *listen, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("front on https://%s -> %s, certificate in %s", ln.Addr(), u, *caOut)
	log.Fatal(http.Serve(ln, httputil.NewSingleHostReverseProxy(u)))
}
