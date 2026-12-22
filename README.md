# Viper Proxy

Viper Proxy carries TON ADNL datagrams and TON DNS requests through two relays.
The Go client provides a packet connection and resolver for applications.

**Ingress and egress must be different operators.** The ingress knows the
client address and forwards to an allowed egress. The egress sees destinations
and DNS questions. A shared administrator or shared traffic logs can link both.

![Who sees what on the direct two-hop path](docs/who-sees-what.png)

The diagram describes the original single-machine demonstration. Its red
warning applies whenever one party controls both relays. With a CDN, the
front also sees the client IP, path, timing and message sizes.

## Start a pair

Use Go 1.26.11 or later. Run each command from a checkout on the indicated
operator's host. Use a dedicated service account and keep its key directory
private. Each relay generates its own X25519 key on first start and prints
the public key. Exchange only the public hex values over a trusted channel.

1. Start the egress. Allow inbound UDP 9100 from the ingress and outbound UDP
   to TON peers, TCP to liteservers and HTTPS for the public TON configuration.
   Pass `-config /path/to/global.config.json` to use a local copy.

   ```sh
   mkdir -m 700 -p run
   go run ./cmd/egress -listen :9100 -key run/egress.key
   ```

2. On the ingress, replace the documentation IP with the egress IP. Open
   UDP 9000 to clients and allow outbound UDP to the listed egress.

   ```sh
   mkdir -m 700 -p run
   go run ./cmd/ingress -listen :9000 -key run/ingress.key -egress 198.51.100.20:9100
   ```

3. Copy [tunnel.json](examples/tunnel.json) to `run/tunnel.json` on the client.
   Replace both addresses and public keys. The egress IP and port must match
   the ingress allowlist. For UDP only, remove `tls`, `cover` and `cdn`.
   Probe connectivity and inspect the selected link.

   ```sh
   go run ./cmd/vp-probe -config run/tunnel.json -net test
   ```

## Optional first-hop fallbacks

The client normally tries UDP, then TLS, then CDN with staggered probes.
It can remember a working mode per network and retry faster links.
Add the corresponding flags to the ingress command and fields to the client.

- For TLS, add `-tls :443 -cover cover.example.com:443`. Allow TCP 443 and
  grant the service permission to bind that port. Use a reachable HTTPS site
  you control and set `cover` to its hostname. Unauthenticated connections
  are forwarded there.
- For CDN, generate a path with `openssl rand -hex 16` and put the result
  after `/assets/` in both the client URL and `-cdn-path`. Add
  `-cdn 127.0.0.1:8080 -cdn-path /assets/REPLACE_WITH_RANDOM_PATH`.
  Terminate HTTPS on the front hostname and forward WebSocket upgrades
  through a local reverse proxy to this HTTP listener. Keep the origin
  private. Use a separate address for the front if TLS already binds 443.

## Signed ingress lists

On a trusted publisher machine, copy [list.json](examples/list.json) to
`run/list.json` and fill in the public endpoints and keys. Generate the
Ed25519 signing key once and keep it private.

```sh
mkdir -m 700 -p run
cp examples/list.json run/list.json
# Edit run/list.json before signing.
go run ./cmd/vplist -key run/list.key -pub
go run ./cmd/vplist -key run/list.key -ttl 720h < run/list.json > run/signed.json
```

Pin the printed public hex as `list_key`. Replace `ingresses` with
`signed_list` containing the base64-encoded signed file in JSON, or set
`client.Config.SignedList` to the raw file bytes in Go. Retain the egress
address and key. Publish a fresh signed list before expiry.

## Limits and checks

- Missing ingress configuration fails closed. Explicit `"one_hop": true`
  with no ingress is for measurements and reveals the client IP to the egress.
- Only traffic routed through the client is covered. Hostname lookups,
  configuration downloads and other application sockets may go directly.
- Timing and volume can identify flows. TLS and CDN transports can be
  detected or blocked. End-to-end content protection depends on ADNL.
- Relays do not authenticate clients. Restrict access and rate-limit traffic
  before exposing a service. Avoid debug logs with real traffic.

Run `nice -n 19 go test ./...` for local tests. The optional live test needs
`VP_TUNNEL` and `VP_HOST`. Set `VP_NETCFG` to a local TON config to avoid a
direct download. See the [wire specification](SPEC.md) and [MIT license](LICENSE).
