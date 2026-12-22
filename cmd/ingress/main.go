// Command ingress is the first Viper Proxy hop: it knows client IPs and forwards only to listed egresses.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"net/netip"
	"strings"

	"github.com/viperfoundation/viper-proxy/cdn"
	"github.com/viperfoundation/viper-proxy/hop"
	"github.com/viperfoundation/viper-proxy/tlsx"
	"github.com/viperfoundation/viper-proxy/wire"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:9000", "UDP address for clients")
	keyPath := flag.String("key", "ingress.key", "X25519 private key file (created if missing)")
	egress := flag.String("egress", "", "comma-separated egress ip:port list this ingress may forward to")
	tlsAddr := flag.String("tls", "", "also accept the TLS look-alike transport on this TCP address (e.g. 0.0.0.0:443)")
	cover := flag.String("cover", "www.example.com:443", "real site that unauthenticated TLS connections are spliced to; clients use its name as SNI")
	cdnAddr := flag.String("cdn", "", "also accept the CDN transport: plain HTTP origin address behind a CDN or TLS reverse proxy (e.g. 127.0.0.1:8080)")
	cdnPath := flag.String("cdn-path", "", "the secret path for -cdn, e.g. /assets/<32 random hex>; must match the list's cdn URL")
	cdnSite := flag.String("cdn-site", "", "directory of the ordinary website served on every other path (default: 404)")
	debug := flag.Bool("debug", false, "log dropped packets")
	flag.Parse()
	hop.Debug = *debug
	key, err := wire.LoadOrCreateKey(*keyPath)
	if err != nil {
		log.Fatal(err)
	}
	allowed := map[netip.AddrPort]bool{}
	for _, s := range strings.Split(*egress, ",") {
		if s = strings.TrimSpace(s); s != "" {
			allowed[netip.MustParseAddrPort(s)] = true
		}
	}
	if len(allowed) == 0 {
		log.Fatal("-egress is required")
	}
	in := &hop.Ingress{Key: key, Egress: allowed}
	a, err := in.Listen(*listen)
	if err != nil {
		log.Fatal(err)
	}
	if *tlsAddr != "" {
		tl, err := tlsx.Listen(*tlsAddr, key, *cover)
		if err != nil {
			log.Fatal(err)
		}
		in.AddLink(tl)
		log.Printf("tls link on %s, cover %s", tl.LocalAddr(), *cover)
	}
	if *cdnAddr != "" {
		if len(*cdnPath) < 17 || (*cdnPath)[0] != '/' {
			log.Fatal("-cdn-path must be / and at least 16 secret characters")
		}
		var decoy http.Handler
		if *cdnSite != "" {
			decoy = http.FileServer(http.Dir(*cdnSite))
		}
		cl, err := cdn.Listen(*cdnAddr, *cdnPath, decoy)
		if err != nil {
			log.Fatal(err)
		}
		in.AddLink(cl)
		log.Printf("cdn origin on %s", cl.LocalAddr())
	}
	log.Printf("ingress on %s, public key %s, egresses %s", a, wire.PublicHex(key), *egress)
	log.Fatal(in.Serve(context.Background()))
}
