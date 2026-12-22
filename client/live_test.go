package client

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/adnl"
	"github.com/xssnick/tonutils-go/adnl/dht"
	"github.com/xssnick/tonutils-go/liteclient"
)

// Live: VP_TUNNEL=run/tunnel.json go test -run Live -v ./client
// Resolves a .ton name through the egress and finds the site's address in the DHT through the tunnel.
func TestLiveResolveAndDHT(t *testing.T) {
	path := os.Getenv("VP_TUNNEL")
	if path == "" {
		t.Skip("VP_TUNNEL not set")
	}
	var cfg Config
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	c, err := Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	host := os.Getenv("VP_HOST")
	if host == "" {
		t.Fatal("set VP_HOST to a live .ton site")
	}
	d, err := c.Resolve(ctx, host)
	if err != nil {
		t.Fatal("resolve:", err)
	}
	id, _ := d.GetSiteRecord()
	t.Logf("%s -> adnl %x", host, id)

	var lsCfg *liteclient.GlobalConfig
	if f := os.Getenv("VP_NETCFG"); f != "" {
		lsCfg, err = liteclient.GetConfigFromFile(f)
	} else {
		lsCfg, err = liteclient.GetConfigFromUrl(ctx, "https://ton-blockchain.github.io/global.config.json")
	}
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := ed25519.GenerateKey(nil)
	gw := adnl.NewGatewayWithNetManager(key, adnl.NewMultiNetReader(c))
	if err := gw.StartClient(); err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	dc, err := dht.NewClientFromConfig(gw, lsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer dc.Close()
	addrs, _, err := dc.FindAddresses(ctx, id)
	if err != nil {
		t.Fatalf("dht: %v (circuits %d, out %d B, in %d B)", err, c.Circuits.Load(), c.WireOut.Load(), c.WireIn.Load())
	}
	for _, a := range addrs.Addresses {
		t.Logf("site address %s:%d", a.IP, a.Port)
	}
	t.Logf("circuits %d, wire out %d B in %d B, payload out %d B in %d B", c.Circuits.Load(), c.WireOut.Load(), c.WireIn.Load(), c.PayloadOut.Load(), c.PayloadIn.Load())
}
