// Command vp-probe measures which Viper Proxy modes work on the network it runs on (a phone hotspot, a home
// ISP) and which one the client would choose. It prints one JSON object and one summary line.
//
//	vp-probe -config tunnel.json -net mts-lte [-out results.jsonl]
//
// No personal data: no addresses (entries are numbered, errors reduced to a kind), the time to the hour,
// and -net is whatever label the tester types.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/viperfoundation/viper-proxy/client"
)

type report struct {
	Tool     string              `json:"tool"`
	Hour     string              `json:"hour"`
	Net      string              `json:"net"`
	Links    []client.LinkResult `json:"links"`
	Selected string              `json:"selected"`
	SelectMs float64             `json:"select_ms"`
	Summary  string              `json:"summary"`
}

func main() {
	cfgPath := flag.String("config", "tunnel.json", "client config (ingresses or a signed list, egress)")
	label := flag.String("net", "", "network label, e.g. mts-lte, beeline-home (required; no names or addresses)")
	burst := flag.Int("burst", 128, "pings sent back to back per link for throughput (~400 B each way)")
	outPath := flag.String("out", "", "append the JSON line to this file too")
	flag.Parse()
	if *label == "" {
		log.Fatal("-net is required, e.g. -net mts-lte")
	}
	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	var cfg client.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		log.Fatal(err)
	}
	cfg.Network, cfg.ModeFile = "", "" // a probe run neither reads nor writes the app's memory
	r := report{Tool: "vp-probe v1", Hour: time.Now().UTC().Format("2006-01-02T15Z"), Net: *label}
	if r.Links, err = client.MeasureLinks(cfg, *burst); err != nil {
		log.Fatal(err)
	}
	t0 := time.Now()
	if c, err := client.Dial(cfg); err != nil {
		r.Selected = "none"
	} else {
		r.Selected = strings.Fields(c.Via)[0]
		c.Close()
	}
	r.SelectMs = float64(time.Since(t0).Milliseconds())
	var parts []string
	for _, l := range r.Links {
		if l.OK {
			parts = append(parts, fmt.Sprintf("%d/%s ok %.0fms rtt %.0fms %d/%d pongs %.0f kbit/s", l.Entry, l.Mode, l.HandshakeMs, l.RTTMs, l.Got, l.Sent, l.DownKbps))
		} else {
			parts = append(parts, fmt.Sprintf("%d/%s BLOCKED (%s)", l.Entry, l.Mode, l.Err))
		}
	}
	r.Summary = fmt.Sprintf("%s: %s -> selector picks %s in %.1fs", r.Net, strings.Join(parts, "; "), r.Selected, r.SelectMs/1000)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.Encode(r)
	line := bytes.TrimSpace(buf.Bytes())
	fmt.Println(string(line))
	fmt.Println(r.Summary)
	if *outPath != "" {
		f, err := os.OpenFile(*outPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			log.Fatal(err)
		}
		f.Write(append(line, '\n'))
		f.Close()
	}
}
