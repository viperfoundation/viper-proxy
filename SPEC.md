# Viper Proxy wire format, v1

Viper Proxy is our own protocol (MIT). It is not adnl-tunnel and does not talk to adnl-tunnel nodes.

A client sends raw ADNL datagrams through two UDP relays, **ingress** then **egress**. The ADNL session
(and the RLDP/HTTP inside it) stays end to end between the client and the TON site, so the relays never
see HTTP. Each relay removes one layer.

```
client ──UDP──▶ ingress ──UDP──▶ egress ──UDP (plain ADNL)──▶ site / DHT node
       outer layer        inner layer
```

## Keys

- Each hop has a static X25519 key pair. Clients know the public keys from their config.
- A **circuit** is one pair of layers. The client makes a fresh X25519 ephemeral key per layer per circuit.
- The ephemeral public key goes on the wire as its **Elligator 2 representative** (`eph_rep`, 32 bytes that
  look uniformly random). The key is "dirty": a random low-order point is added, so representatives are not
  all in the prime-order subgroup. That point vanishes in X25519 because the hop's scalar is a multiple of 8.
  About half of all keys have no representative, and the client draws again.
- Per layer: `shared = X25519(eph, hop_static)`,
  `k = HKDF-SHA256(ikm = shared, salt = eph_rep || hop_pub, info = "viper-proxy v1 layer", L = 96)`,
  `k_fwd = k[0:32]` (client to hop), `k_bwd = k[32:64]` (hop to client), `k_hp = k[64:96]` (header
  protection). AEAD: ChaCha20-Poly1305 (RFC 8439). An all-zero shared secret (low-order point) is refused.
- This is a one-way key exchange (the shape of Noise `N`): the client authenticates the hop, the hop does
  not authenticate the client. Forward secrecy is only against client compromise. If a hop's static key
  leaks, recorded traffic for that hop's layer can be decrypted. Rotate hop keys.

## Layer packet

```
eph_rep[32] | masked_counter[8] | ChaCha20-Poly1305(key, nonce = 0x00000000 || counter, ad = eph_rep || counter[8, big endian], plaintext)
masked_counter = counter XOR SHA-256(k_hp || tag)[0:8]          tag = last 16 bytes of the packet
```

Overhead: 56 bytes. `eph_rep` doubles as the circuit id; every packet carries it, so there is no handshake
round trip and a lost first packet costs nothing. Counters start at 1, one counter per direction. The mask
(like QUIC header protection) hides the low-entropy counter: on the client link every byte of every packet
is indistinguishable from random to anyone without the hop's key.

**Replay:** each side keeps a 64-packet sliding window per circuit (RFC 6479 style). A counter is accepted
once, only if it is newer than the highest seen or within 64 of it. The window moves only after the AEAD
tag verifies, so forged counters cannot push it. Hops expire a circuit after 10 min idle and keep its id
refused for 1 h (tombstone); clients drop circuits after 5 min idle, so they never reuse an expired id.

## Inner (egress) plaintext: the cell

```
type[1] | addr[18] | len[2] | data[len] | zero padding
```

- `addr` = 16-byte IPv6 (IPv4 is IPv4-mapped) + 2-byte port.
- The whole cell is padded to exactly 256, 1280 or 2080 bytes, the smallest that fits. Other sizes are
  refused. Max `data` = 2059 bytes (tonutils-go reads ADNL datagrams into 2048-byte buffers).
- Types:
  - `1 Data`: client to egress, `addr` = destination (site or DHT node), `data` = one ADNL datagram.
    Egress to client, `addr` = source, `data` = the reply datagram.
  - `2 Resolve`: `data` = a TON DNS name (at most 253 bytes). The egress resolves it through its own
    liteservers.
  - `3 Resolved`: `data` = status (`0` ok, `1` no such record, `2` failed) + BOC of the domain's record
    dictionary.

## Outer (ingress) plaintext

```
len[2] | body[len] | 0..63 random bytes            (both directions)
client -> ingress body:  egress_addr[18] | inner layer packet
ingress -> client body:  inner layer packet (the egress's reply, as is)
```

The random tail (0 to 63 bytes, fresh per packet) keeps datagram lengths on the client link from being a
fixed signature. Datagram sizes: client to ingress `cell + 132 + pad` (388..451, 1412..1475, 2212..2275
bytes); ingress to client `cell + 114 + pad`; ingress to egress and back `cell + 56` (no padding on that
link).

**Ping.** A body of `egress_addr = [::]:0` followed by 312 random bytes (the size of a small cell) is a
liveness probe. The ingress answers on the same circuit with a body of 312 random bytes. The client uses it
to choose a working ingress and transport.

## Client link transports

The client-to-ingress link is pluggable; the layers above do not change.

- **UDP** (fast path): one layer packet per datagram.
- **TLS look-alike** (fallback for networks that drop or throttle unknown UDP): TCP to port 443.
  - The client sends a current browser ClientHello (uTLS) with the SNI of a real cover site: Safari 26.3
    on Apple systems (the iOS and macOS apps), Chrome (uTLS `HelloChrome_Auto`) elsewhere. Its JA4 equals
    the one this Mac's own TLS stack (URLSession, macOS 26.5.1) sends: `t13d2013h2_a09f3c656075_7f0f34a4126d`.
  - The 32-byte legacy session_id carries the proof:
    `nonce[16] | HMAC-SHA256(k_auth, client_random || nonce || unix_minute)[0:16]`, with
    `k_auth = HKDF-SHA256(ikm = ingress X25519 public key, info = "viper-proxy tls auth v1")`. It is accepted
    for the current minute ±1, and each client_random only once.
  - A connection without a valid proof (a scanner, a censor's probe, a replayed hello, plain HTTP) is spliced
    byte for byte to the real cover site, so the prober gets that site's real certificate and pages.
  - An authenticated connection gets a TLS 1.3 handshake (Go crypto/tls) with a throwaway certificate for
    the cover name, whose serial is `HMAC(k_auth, "server" || client_random)[0:16]`. The client checks the
    serial, so it refuses the real cover site or a man in the middle.
  - Inside the TLS stream each layer packet is framed as `dlen[2] | plen[2] | packet[dlen] | padding[plen]`.
    `dlen = 0` is a cover frame (padding only). Steady-state cost: 4 bytes per packet.
  - **Cover shape** (against "TLS inside TLS" detection, Xue et al., USENIX Security 2024). The censor's
    classifier reads the sizes, directions and bursts of the first 25 packets after the outer handshake and
    finds the inner handshake there: a large first client burst and extra round trips. Padding alone cannot
    hide that (padding only grows sizes; the paper, §8). So no real packet goes out until the connection
    has replayed the record shape of a recorded HTTPS connection with cover frames:
    - a shape is the signed sizes of the first 25 records of a real connection after its handshake
      (`+` client to server, `-` back); the client picks one at random from its library;
    - it sends the shape inside the padding of its first cover frame: `count[1] | size[2] (int16)...`,
      cut to what fits in that record;
    - then both sides walk it: the client writes its records (padding = size - 26, minus 0..8 bytes of
      jitter, never more so a record is not split), the ingress answers each run of client records with
      its own run; real packets wait until the shape ends.
    - Cost (loopback, 25 ms simulated one-way delay, 30 connections): first answer after dial 105 ms -> 419
      ms median (+~6 round trips), about 4.4 KB -> 54-60 KB of TCP per connection, once per connection.
    - Measured (tlsx/shape_test.go): a logistic classifier on the paper's features, retrained by the
      censor on our shaped traffic, tells the tunnel from HTTPS browsing with held-out accuracy 1.00
      before and 0.49-0.64 after (25-record window, 5 runs). With a 50-record window it is 0.89-0.96: the
      inner traffic still shows right after the shape.
    - Tried and dropped: padding the first 16 frames each way to 900-1400 bytes plus one cover round trip
      (XTLS Vision-like): accuracy stayed 1.00.
  - TLS here is camouflage. The Viper Proxy layers inside are the security.
- **CDN** (fallback for networks that also block the ingress's IP): real HTTPS to a front domain served by a
  CDN or any TLS reverse proxy, then a WebSocket (RFC 6455) on a secret path. Idea: Tor's WebTunnel.
  - The client sends a uTLS ClientHello (the same preset as the TLS look-alike) with ALPN `http/1.1` only, as
    a browser does for a WebSocket connection, and checks the front's certificate normally (system roots, or
    `cdn_roots` from the config for a self-hosted front).
  - `GET <secret path>` with `Upgrade: websocket`; the front forwards it to the ingress's plain-HTTP origin.
    The ingress answers `101` only for the exact secret path (constant-time compare) with a valid upgrade.
    Every other request, a wrong path, or the right path without the upgrade gets the ordinary website
    (`-cdn-site`, or 404).
  - Each layer packet is one binary WebSocket message. No compression extension.
  - The CDN sees the front name, the path, sizes and timing; the Viper Proxy layers inside are the security.
    The ingress keys WebSocket clients by a counter, not by address (behind a CDN that is the CDN's edge).
- **Selection** (client/select.go). Every (ingress, mode) pair is a candidate: ingresses in random order,
  modes UDP, then TLS, then CDN, and the mode that last worked on this network first. Candidates are raced
  happy-eyeballs style: the next one starts when the one before fails or after 250 ms, and the first link
  that answers a ping (2 tries within the probe timeout, 2 s) wins; slower links that answer later are
  closed. A UDP ping answers in one round trip and TLS or CDN in about three, so UDP wins whenever it works.
  - **Memory per network.** The app passes `network` (an id of the current network from the OS). The client
    keeps `SHA-256("viper-proxy network v1\n" || network)[0:8] -> mode` in memory and, if `mode_file` is
    set, in that file on the device. The raw id is never stored, and nothing leaves the device.
  - **Mid-session.** A ping on the link in use every 30 s; no answer, or a TLS/CDN connection that closes,
    starts a new race at once (and again every probe timeout while nothing answers). On TLS or CDN, the
    faster modes are raced again every 5 min and the client moves back when one answers. A new link to the
    same ingress keeps every circuit (the ingress follows a circuit to its newest authenticated link); a
    different ingress drops them and they are made again on demand.
  - **Never direct.** With no link, packets are dropped until one answers. 1-hop mode is only used when the
    config says `one_hop: true`; a config with no ingress, or an empty or fully blocked list, is an error.

## Signed ingress list

```
{"list": {"version": n, "expires": RFC3339, "ingresses": [{"udp": "ip:port", "tls": "ip:443", "key": "hex X25519", "cover": "www.site",
                                                          "cdn": "https://front.example/secret-path"}]},
 "sig": base64 Ed25519("viper-proxy list v1\n" || list bytes)}
```

Every field is optional except `key`; an entry may be CDN-only (`cdn` + `key`). The `cdn` URL holds the front
host and the secret path; `key` pins the ingress behind it (only that ingress can answer the ping), so a
front that forwards elsewhere fails like a blocked link. The signature covers all of it.
The client carries only the list key's public half (`list_key`) and refuses a bad signature or an expired
list. Anyone can run an ingress; the list holder decides which ones clients see. `cmd/vplist` signs.

## Relay rules

Ingress:
- Opens the outer layer. Forwards the inner packet only to an egress in its allow-list, so it is not an
  open UDP relay.
- Binds an inner circuit id to exactly one outer circuit and one egress.
- Sends a reply from the egress back to the circuit's last authenticated client address, sealed with the
  outer `k_bwd`.

Egress:
- Opens the inner layer.
- On the first `Data` packet, binds the circuit to that one destination and opens a new UDP socket for it
  (one source port per circuit). Packets for any other destination on that circuit are dropped.
- Refuses loopback, private and non-unicast destinations.
- Seals replies to the previous hop's address.

## Circuits on the client

- One circuit per destination address (each DHT node and each site address gets its own keys and its own
  egress port).
- One fresh circuit per DNS question.
- One link (a UDP socket, or one TCP/TLS connection), to the ingress. The client opens no other socket: no
  DHT, liteserver or site traffic leaves it directly.

1-hop mode (`one_hop: true`, no ingress, the client sends inner packets straight to the egress) exists only for
measurements. In it the egress sees the client's IP.

## Not protected

- **Timing and volume.** Packets are forwarded at once, with no batching, delay or cover traffic. An
  observer of both sides, or the ingress together with the site or the egress, can match flows by timing.
- **Size class.** Padding hides exact sizes, but the cell class (256, 1280 or 2080, plus 0 to 63 bytes) is
  visible, and so is the number of packets.
- **Repeated circuit id.** `eph_rep` is random-looking, but it repeats in every packet of a circuit. A DPI box
  can see that the first 32 bytes repeat within a UDP flow. Rotating ids per packet is future work.
- **TLS fingerprint drift.** The ClientHello is uTLS Safari 26.3 (a pinned uTLS master commit; no
  release has it yet). It goes stale as browsers move on and needs updating with uTLS. uTLS has no iOS
  Safari preset newer than iOS 14; that iOS Safari 26 sends the same hello as the macOS stack is not
  checked on a phone. The server side is Go crypto/tls, whose ServerHello and record sizes are not the
  cover site's.
- **Cover shape limits.** The built-in shapes are recorded from Go's own HTTP/1.1 and HTTP/2 on loopback,
  not from browsers on real networks, and the test measures records, not TCP segments, without real
  RTT. A censor who looks past the first 25 packets, or who learns the finite shape library, can still
  tell. Real browser captures and a larger library are the next step.
- **CDN mode.** The CDN operator sees the front name, the secret path, every WebSocket message's size and time,
  and the client's IP: it is a third party in the ingress's position. Its WebSocket idle timeout and restarts
  close links (the selector then races again). A censor that throttles the CDN's IPs breaks this mode on that CDN; vp-probe shows it.
- **Same operator.** If one party runs both hops, it links client to site.
- **Hop authentication of clients.** None yet; access control (Privacy Pass) is future work.
