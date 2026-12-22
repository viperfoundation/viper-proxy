package hop_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/viperfoundation/viper-proxy/client"
)

// The client must open no socket except its link to the ingress. The kernel checks it: the client runs in a
// child process under a macOS sandbox that kills it (SIGKILL) on any outbound IP packet or connection that is
// not to the ingress port. The control child adds one direct packet to the site and must die.
func TestClientOpensNoDirectSocket(t *testing.T) {
	if cfg := os.Getenv("VP_NOLEAK_CFG"); cfg != "" {
		noLeakChild(t, cfg)
		return
	}
	if runtime.GOOS != "darwin" {
		t.Skip("needs macOS sandbox-exec")
	}
	if _, err := exec.LookPath("sandbox-exec"); err != nil {
		t.Skip(err)
	}
	n := start(t, true)
	s := newSite(t)
	cfg, _ := json.Marshal(n.cfg)
	_, port, _ := net.SplitHostPort(n.ingAddr)
	profile := fmt.Sprintf(`(version 1)(allow default)
(deny network-outbound (remote ip) (with send-signal SIGKILL))
(allow network-outbound (remote ip "localhost:%s"))`, port)
	child := func(direct string) ([]byte, error) {
		cmd := exec.Command("sandbox-exec", "-p", profile, os.Args[0], "-test.run=^TestClientOpensNoDirectSocket$", "-test.v")
		cmd.Env = append(os.Environ(), "VP_NOLEAK_CFG="+string(cfg), "VP_NOLEAK_SITE="+s.pc.LocalAddr().String(), "VP_NOLEAK_DIRECT="+direct)
		return cmd.CombinedOutput()
	}
	if out, err := child(""); err != nil {
		t.Fatalf("client through the tunnel: %v\n%s", err, out)
	}
	if out, err := child("1"); err == nil || !strings.Contains(err.Error(), "killed") {
		t.Fatalf("control: a direct packet was not caught: %v\n%s", err, out)
	}
}

func noLeakChild(t *testing.T, cfgJSON string) {
	var cfg client.Config
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		t.Fatal(err)
	}
	site, err := net.ResolveUDPAddr("udp", os.Getenv("VP_NOLEAK_SITE"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Resolve(ctx, "known.ton"); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, site, "sandboxed")
	if os.Getenv("VP_NOLEAK_DIRECT") != "" {
		d, err := net.Dial("udp", site.String())
		if err == nil {
			d.Write([]byte("direct"))
		}
		t.Fatal("still alive after a direct packet")
	}
}
