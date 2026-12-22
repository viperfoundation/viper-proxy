// Command egress is the last Viper Proxy hop: it talks to TON sites, DHT nodes and liteservers from its own IP.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"time"

	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/liteclient"
	"github.com/xssnick/tonutils-go/ton"
	"github.com/xssnick/tonutils-go/ton/dns"

	"github.com/viperfoundation/viper-proxy/hop"
	"github.com/viperfoundation/viper-proxy/wire"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:9100", "UDP address for ingresses")
	keyPath := flag.String("key", "egress.key", "X25519 private key file (created if missing)")
	config := flag.String("config", "https://ton-blockchain.github.io/global.config.json", "TON global config URL or file, for liteservers")
	debug := flag.Bool("debug", false, "log dropped packets")
	flag.Parse()
	hop.Debug = *debug
	key, err := wire.LoadOrCreateKey(*keyPath)
	if err != nil {
		log.Fatal(err)
	}
	resolve, err := resolver(*config)
	if err != nil {
		log.Fatal(err)
	}
	eg := &hop.Egress{Key: key, Resolve: resolve}
	a, err := eg.Listen(*listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("egress on %s, public key %s", a, wire.PublicHex(key))
	log.Fatal(eg.Serve(context.Background()))
}

func resolver(cfgPath string) (hop.Resolver, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var cfg *liteclient.GlobalConfig
	var err error
	if len(cfgPath) > 8 && cfgPath[:8] == "https://" {
		cfg, err = liteclient.GetConfigFromUrl(ctx, cfgPath)
	} else {
		cfg, err = liteclient.GetConfigFromFile(cfgPath)
	}
	if err != nil {
		return nil, err
	}
	pool := liteclient.NewConnectionPool()
	if err = pool.AddConnectionsFromConfig(ctx, cfg); err != nil {
		return nil, err
	}
	api := ton.NewAPIClient(pool)
	var root *address.Address
	for i := 0; i < 5; i++ {
		if root, err = dns.GetRootContractAddr(ctx, api); err == nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	dc := dns.NewDNSClient(api, root)
	return func(ctx context.Context, name string) ([]byte, error) {
		d, err := dc.Resolve(ctx, name)
		if errors.Is(err, dns.ErrNoSuchRecord) {
			return nil, hop.ErrNoRecord
		}
		if err != nil {
			return nil, err
		}
		if c := d.Records.AsCell(); c != nil {
			return c.ToBOC(), nil
		}
		return nil, nil
	}, nil
}
