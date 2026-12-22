package client

import (
	"errors"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/viperfoundation/viper-proxy/wire"
)

// LinkResult is one link measured by MeasureLinks (cmd/vp-probe). It holds no addresses: entries are
// numbered in config order, errors are reduced to a kind.
type LinkResult struct {
	Entry       int     `json:"entry"`
	Mode        string  `json:"mode"`
	OK          bool    `json:"ok"`
	HandshakeMs float64 `json:"handshake_ms,omitempty"` // dial + first ping answered
	RTTMs       float64 `json:"rtt_ms,omitempty"`       // median of 5 pings on the open link
	Sent        int     `json:"burst_sent,omitempty"`
	Got         int     `json:"burst_got,omitempty"` // a cut at about 16 KB down is the Russian throttle of CDN IPs
	DownKB      float64 `json:"burst_down_kb,omitempty"`
	DownKbps    float64 `json:"burst_kbps,omitempty"`
	Err         string  `json:"err,omitempty"`
}

// MeasureLinks dials every mode of every ingress in turn and measures it: handshake, RTT and a burst of
// pings back to back (each answer is about 400 bytes) for throughput.
func MeasureLinks(cfg Config, burst int) ([]LinkResult, error) {
	entries, err := cfg.entries()
	if err != nil {
		return nil, err
	}
	if cfg.ProbeTimeout == 0 {
		cfg.ProbeTimeout = 4 * time.Second
	}
	cfg.Network = "" // measuring must not change the remembered mode
	var out []LinkResult
	for i, e := range entries {
		var tried []string
		for _, cd := range candidates(cfg, []Ingress{e}, &tried) {
			r := LinkResult{Entry: i, Mode: cd.mode}
			t0 := time.Now()
			conn, err := cd.tr.Dial(cd.addr)
			if err == nil {
				if err = probe(conn, cd.key, cfg.ProbeTimeout); err != nil {
					conn.Close()
				}
			}
			if err != nil {
				r.Err = errKind(err)
				out = append(out, r)
				continue
			}
			r.OK, r.HandshakeMs = true, ms(time.Since(t0))
			r.RTTMs = rtt(conn, cd, cfg.ProbeTimeout)
			r.Sent, r.Got, r.DownKB, r.DownKbps = pingBurst(conn, cd, burst)
			conn.Close()
			out = append(out, r)
		}
	}
	return out, nil
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func rtt(conn net.Conn, cd cand, timeout time.Duration) float64 {
	var rs []float64
	for i := 0; i < 5; i++ {
		t0 := time.Now()
		if probe(conn, cd.key, timeout) == nil {
			rs = append(rs, ms(time.Since(t0)))
		}
	}
	if len(rs) == 0 {
		return 0
	}
	sort.Float64s(rs)
	return rs[len(rs)/2]
}

func pingBurst(conn net.Conn, cd cand, n int) (sent, got int, kb, kbps float64) {
	l, err := wire.NewClient(cd.key)
	if err != nil || n == 0 {
		return
	}
	t0 := time.Now()
	go func() {
		for i := 0; i < n; i++ {
			if _, err := conn.Write(l.Seal(wire.Frame(wire.Ping()))); err != nil {
				return
			}
		}
	}()
	sent = n
	var bytes int
	var last time.Time
	buf := make([]byte, 65536)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer conn.SetReadDeadline(time.Time{})
	for got < n {
		m, err := conn.Read(buf)
		if err != nil {
			if _, udp := conn.(*net.UDPConn); udp && !errors.Is(err, net.ErrClosed) && !isTimeout(err) {
				continue
			}
			break
		}
		if _, err := l.Open(buf[:m]); err == nil {
			got++
			bytes += m
			last = time.Now()
		}
	}
	kb = float64(bytes) / 1024
	if got > 1 {
		kbps = float64(bytes) * 8 / 1000 / last.Sub(t0).Seconds()
	}
	return
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// errKind keeps the kind of failure and drops addresses (a local address could identify the tester).
func errKind(err error) string {
	s := err.Error()
	if strings.HasPrefix(s, "cdn: front answered") {
		return strings.TrimPrefix(s, "cdn: ") // the HTTP status: a block page or a wrong path
	}
	for _, k := range []string{"no answer", "timeout", "refused", "reset", "certificate", "front answered", "EOF", "no route", "unreachable"} {
		if strings.Contains(s, k) {
			return k
		}
	}
	if isTimeout(err) {
		return "timeout"
	}
	return "error"
}
