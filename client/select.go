package client

import (
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	mrand "math/rand/v2"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/viperfoundation/viper-proxy/cdn"
	"github.com/viperfoundation/viper-proxy/tlsx"
	"github.com/viperfoundation/viper-proxy/wire"
)

// Modes, fastest first. The selector races them happy-eyeballs style: each next attempt starts when the one
// before fails or after Stagger, whichever is first, and the first link that answers a ping wins. A plain
// UDP ping answers in 1 RTT, TLS in about 3, the CDN in about 3 plus the CDN's hop, so when UDP works it wins
// the race on its own.
var modeRank = map[string]int{"udp": 0, "tls": 1, "cdn": 2}

type cand struct {
	mode, addr string
	key        *ecdh.PublicKey
	tr         Transport
}

// candidates lists every (ingress, mode) pair: ingresses in random order, then sorted by mode, with the mode
// remembered for this network first.
func candidates(cfg Config, entries []Ingress, tried *[]string) []cand {
	mrand.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })
	var roots *x509.CertPool
	if len(cfg.CDNRoots) > 0 {
		roots = x509.NewCertPool()
		roots.AppendCertsFromPEM(cfg.CDNRoots)
	}
	var cs []cand
	for _, e := range entries {
		key, err := wire.ParsePublic(e.Key)
		if err != nil {
			*tried = append(*tried, "bad key "+e.Key)
			continue
		}
		if e.UDP != "" {
			tr := cfg.Transport
			if tr == nil {
				tr = UDP{}
			}
			cs = append(cs, cand{"udp", e.UDP, key, tr})
		}
		if e.TLS != "" {
			cs = append(cs, cand{"tls", e.TLS, key, tlsx.Client{Key: key, ServerName: e.Cover}})
		}
		if e.CDN != "" {
			cs = append(cs, cand{"cdn", e.CDN, key, cdn.Client{Roots: roots}})
		}
	}
	first := rememberedMode(cfg)
	rank := func(m string) int {
		if m == first {
			return -1
		}
		return modeRank[m]
	}
	sort.SliceStable(cs, func(i, j int) bool { return rank(cs[i].mode) < rank(cs[j].mode) })
	return cs
}

type raceResult struct {
	c    cand
	conn net.Conn
	err  error
}

// race returns the first candidate whose link answers a ping. Losers that answer later are closed.
func race(cs []cand, timeout, stagger time.Duration) (cand, net.Conn, []string, error) {
	ch := make(chan raceResult, len(cs))
	next, pending := 0, 0
	var tried []string
	launch := func() {
		cd := cs[next]
		next++
		pending++
		go func() {
			conn, err := cd.tr.Dial(cd.addr)
			if err == nil {
				if err = probe(conn, cd.key, timeout); err != nil {
					conn.Close()
					conn = nil
				}
			}
			ch <- raceResult{cd, conn, err}
		}()
	}
	timer := time.NewTimer(stagger)
	defer timer.Stop()
	for {
		if pending == 0 {
			if next == len(cs) {
				return cand{}, nil, tried, errors.New("no link answered")
			}
			launch()
			timer.Reset(stagger)
		}
		select {
		case <-timer.C:
			if next < len(cs) {
				launch()
				timer.Reset(stagger)
			}
		case r := <-ch:
			pending--
			if r.err == nil {
				go func(n int) { // close the slower links that still come in
					for ; n > 0; n-- {
						if l := <-ch; l.conn != nil {
							l.conn.Close()
						}
					}
				}(pending)
				return r.c, r.conn, tried, nil
			}
			tried = append(tried, r.c.mode+" "+r.c.addr+": "+r.err.Error())
			if next < len(cs) {
				launch()
				timer.Reset(stagger)
			}
		}
	}
}

// probe sends a liveness ping on a throwaway outer circuit, twice within timeout, and reads the link
// directly for the answer (before the Conn's read loop owns it).
func probe(conn net.Conn, key *ecdh.PublicKey, timeout time.Duration) error {
	l, err := wire.NewClient(key)
	if err != nil {
		return err
	}
	defer conn.SetReadDeadline(time.Time{})
	buf := make([]byte, 65536)
	for i := 0; i < 2; i++ {
		if _, err := conn.Write(l.Seal(wire.Frame(wire.Ping()))); err != nil {
			return err
		}
		conn.SetReadDeadline(time.Now().Add(timeout / 2))
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break
				}
				if _, udp := conn.(*net.UDPConn); udp && !errors.Is(err, net.ErrClosed) {
					continue // ICMP port unreachable: keep waiting for the deadline, like the read loop
				}
				return err
			}
			if pt, err := l.Open(buf[:n]); err == nil {
				if _, err := wire.Unframe(pt); err == nil {
					return nil
				}
			}
		}
	}
	return errors.New("no answer")
}

// The mode that worked last on a network is kept on the device only: in memory, and in Config.ModeFile if
// set. The key is a hash of the network id the app supplies (never the raw id, an SSID for example).
var modes = struct {
	sync.Mutex
	m map[string]string
}{m: map[string]string{}}

func netKey(network string) string {
	h := sha256.Sum256([]byte("viper-proxy network v1\n" + network))
	return hex.EncodeToString(h[:8])
}

func rememberedMode(cfg Config) string {
	if cfg.Network == "" {
		return ""
	}
	modes.Lock()
	defer modes.Unlock()
	if cfg.ModeFile != "" {
		if b, err := os.ReadFile(cfg.ModeFile); err == nil {
			json.Unmarshal(b, &modes.m)
		}
	}
	return modes.m[netKey(cfg.Network)]
}

func remember(cfg Config, mode string) {
	if cfg.Network == "" {
		return
	}
	modes.Lock()
	defer modes.Unlock()
	modes.m[netKey(cfg.Network)] = mode
	if cfg.ModeFile != "" {
		b, _ := json.Marshal(modes.m)
		os.WriteFile(cfg.ModeFile, b, 0o600)
	}
}
