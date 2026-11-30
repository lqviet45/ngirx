# NgirX

**A small, resource-friendly reverse proxy and static file server written in Rust.**

[![CI](https://github.com/lqviet45/ngirx/actions/workflows/ci.yml/badge.svg)](https://github.com/lqviet45/ngirx/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

> **Status: early development (v0.2 in progress).** NgirX is usable for experiments and
> small deployments, but it is not production hardened yet. Expect breaking
> config changes before 1.0.

## Why NgirX?

nginx is excellent software, and NgirX is not trying to replace it everywhere.
It exists for the common case on a small VPS: *"put a few apps behind one
port and serve a static site"*, where we want:

- **Predictable, small resource use.** One process, an async runtime with a
  configurable number of worker threads, no per-worker memory duplication.
  The v0.1 release binary is under 3 MB and idles at about 5 MB RSS.
- **Memory safety.** The whole request path is safe Rust on top of
  [`tokio`](https://tokio.rs), [`hyper`](https://hyper.rs) and
  [`rustls`](https://github.com/rustls/rustls) — no C parsing of untrusted input.
- **A config you can read.** Plain TOML with strict validation: unknown keys
  and conflicting options are errors, not silent surprises. `ngirx check`
  tells you exactly which route is wrong.
- **Structured logs by default.** One access-log event per request, as text
  or JSON, ready for Loki, Vector, Elasticsearch, etc.
- **A single static binary.** No modules to compile, no include trees.

## Features

- HTTP/1.1 server with keep-alive, header read timeout and graceful shutdown
  (SIGTERM / Ctrl-C)
- **HTTPS** (rustls, TLS 1.2 / 1.3) on a second listener, with **SNI**:
  several certificates per listener, exact or `*.example.com` names, and a
  default certificate for clients without a matching name *(v0.2)*
- **Automatic certificates** via ACME (Let's Encrypt or another CA) with
  the HTTP-01 challenge, renewed in the background and swapped in without a
  restart *(v0.3)*
- **HTTP/2** for clients over TLS, negotiated with ALPN (`h2`, falling back
  to `http/1.1`), with a per-connection stream limit to bound memory *(v0.2)*
- Routing by **host** (exact or `*.example.com`) and **path prefix**
  (segment aware, longest match wins)
- **Reverse proxy** to HTTP/1.1 upstreams with connection pooling,
  `X-Forwarded-For` / `-Proto` / `-Host`, hop-by-hop header stripping,
  optional prefix stripping, `Host` preservation and per-route timeouts
  (502 / 504 on failure)
- **Load balancing** across several upstreams (`round_robin`, `least_conn`,
  `ip_hash`) with passive failure detection, one automatic retry for
  bodyless `GET`/`HEAD`/`OPTIONS`, and optional active health checks *(v0.3)*
- **Rate limiting** per route and client IP (token bucket, `429` with
  `Retry-After`), with bounded memory *(v0.3)*
- **Prometheus metrics** on a separate listener: requests by route and
  status class, latency histograms, upstream health, connections, reloads,
  memory *(v0.3)*
- **Static files** with index files, directory redirects, MIME types,
  `Last-Modified` / `If-Modified-Since`, `HEAD`, and path traversal +
  symlink-escape protection
- **Hot reload** on `SIGHUP`: routes, compression and TLS certificates are
  swapped atomically without dropping connections; a broken config is
  rejected and the running one stays *(v0.2)*
- **WebSocket** (and any HTTP/1.1 `Upgrade`) proxying *(v0.2)*
- **gzip / brotli** response compression for text-like content, streamed
  with bounded memory *(v0.2)*
- **Structured access logs** (`text` or `json`)

## Quick start

```sh
git clone https://github.com/lqviet45/ngirx
cd ngirx
cargo build --release
./target/release/ngirx --config examples/ngirx.toml
# then open http://127.0.0.1:8080
```

Validate a config without starting the server:

```sh
ngirx --config /etc/ngirx/ngirx.toml check
```

The config path can also be set with `NGIRX_CONFIG`.

## Configuration

```toml
[server]
listen = "0.0.0.0:8080"
workers = 2                    # 0 = one per CPU core

[log]
level = "info"                 # RUST_LOG overrides this
format = "json"                # or "text"
access_log = true

# API backend, /api prefix removed before forwarding
[[route]]
path = "/api"
proxy = "http://127.0.0.1:3000"
strip_prefix = true
timeout_secs = 30

# A whole virtual host
[[route]]
host = "app.example.com"
proxy = "http://127.0.0.1:4000"
preserve_host = true

# Everything else
[[route]]
root = "/var/www/html"
index = "index.html"
```

### Load balancing

```toml
[[route]]
host = "api.example.com"
upstreams = ["http://10.0.0.11:3000", "http://10.0.0.12:3000", "http://10.0.0.13:3000"]
balance = "least_conn"        # round_robin (default) | least_conn | ip_hash
max_fails = 3                 # connect errors / timeouts in a row ...
fail_timeout_secs = 10        # ... take an upstream out for this long

[route.health_check]          # optional
path = "/healthz"             # 2xx or 3xx = healthy
interval_secs = 10
timeout_secs = 2
unhealthy_threshold = 2       # failed checks in a row before "down"
healthy_threshold = 1         # passed checks in a row before "up" again
```

- `round_robin` takes turns; `least_conn` picks the upstream with the fewest
  requests waiting for a response head; `ip_hash` keeps a client IP on the
  same upstream while it is up (and moves it while it is down).
- **Passive checks** are always on: `max_fails` connect errors or timeouts
  in a row take an upstream out of rotation for `fail_timeout_secs`. HTTP
  error statuses (500, 503...) do not count.
- **Retry**: when an upstream cannot be connected to, a `GET`, `HEAD` or
  `OPTIONS` without a body is sent once to another upstream. Other requests
  are never replayed, because they may not be safe to repeat.
- **Active checks** (`[route.health_check]`) send `GET <path>` to every
  upstream on their own schedule; an upstream that fails them gets no
  traffic until it passes again.
- If every upstream is down, requests are still spread over all of them
  rather than failing outright.
- Health state starts fresh (everything up) after a config reload.

### Rate limiting

```toml
[[route]]
path = "/login"
proxy = "http://127.0.0.1:3000"

[route.rate_limit]
requests_per_second = 1     # sustained rate per client (fractions allowed)
burst = 5                   # requests allowed at once (default: 2 x rate)
max_clients = 100000        # clients tracked for this route (default)
```

Each client gets a token bucket per route: up to `burst` requests at once,
refilled at `requests_per_second`. A request without a token gets
`429 Too Many Requests` with `Retry-After` and never reaches the upstream
or the disk. Clients are identified by the TCP peer address; IPv6
addresses are grouped by /64. Memory is bounded by `max_clients`: idle
clients (whose bucket is full again) are forgotten first. Buckets start
fresh after a config reload.

> If NgirX sits behind a CDN or another proxy, every request comes from
> that proxy's addresses and they share one bucket. Trusting
> `X-Forwarded-For` from known proxies is planned.

### Metrics

```toml
[metrics]
listen = "127.0.0.1:9090"   # default; keep it private, there is no auth
path = "/metrics"           # default
```

Prometheus text format, served on its own listener so it is never exposed
on the public ports:

| Metric | Type | Labels |
|---|---|---|
| `ngirx_http_requests_total` | counter | `route`, `code` (`2xx`...) |
| `ngirx_http_request_duration_seconds` | histogram | `route` (time to response head) |
| `ngirx_rate_limited_total` | counter | `route` |
| `ngirx_upstream_up` | gauge | `route`, `upstream` |
| `ngirx_upstream_active_requests` | gauge | `route`, `upstream` |
| `ngirx_upstream_requests_total` | counter | `route`, `upstream` |
| `ngirx_upstream_failures_total` | counter | `route`, `upstream` |
| `ngirx_connections_accepted_total` | counter | `listener` (`http`, `https`) |
| `ngirx_connections_open` | gauge | |
| `ngirx_tls_handshake_failures_total` | counter | |
| `ngirx_config_reloads_total` | counter | `result` (`ok`, `error`) |
| `ngirx_build_info`, `ngirx_start_time_seconds` | gauge | `version` |
| `process_resident_memory_bytes`, `process_virtual_memory_bytes`, `process_open_fds` | gauge | (Linux) |

`route` is the route label (`host/path`, `*` for any host); requests that
match no route use `route="-"`. Route counters continue across reloads;
upstream counters restart with the new config. Changing `metrics.listen`
needs a restart.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: ngirx
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

### HTTPS and HTTP/2

Add a `[tls]` section to open an HTTPS listener next to `server.listen`.
Both listeners use the same routes.

```toml
[tls]
listen = "0.0.0.0:443"
http2 = true                     # offer h2 via ALPN (default true)
http2_max_concurrent_streams = 100
handshake_timeout_secs = 10

[[tls.cert]]
domains = ["example.com", "www.example.com"]
cert = "/etc/letsencrypt/live/example.com/fullchain.pem"
key = "/etc/letsencrypt/live/example.com/privkey.pem"
default = true                   # served when SNI matches nothing

[[tls.cert]]
domains = ["*.apps.example.com"]
cert = "/etc/ngirx/apps/fullchain.pem"
key = "/etc/ngirx/apps/privkey.pem"
```

- The certificate is chosen from the client's SNI name: exact match first,
  then a wildcard one label deep (`*.apps.example.com` covers
  `a.apps.example.com`, not `a.b.apps.example.com`), then the `default`
  certificate (or the first one if none is marked).
- `ngirx check` loads every certificate and key and fails if a key does not
  match its certificate, or a domain is listed twice.
- Proxied requests from HTTPS clients get `X-Forwarded-Proto: https`.
  Upstreams are always reached over HTTP/1.1, also for HTTP/2 clients.
- HTTP/2 is only offered over TLS (no cleartext `h2c`).
- Certificates from files are read at startup and on reload (`SIGHUP`);
  automatic ones (below) are swapped in as soon as they are issued.

| Key | Default | Description |
|---|---|---|
| `tls.listen` | — (required) | Address for HTTPS |
| `tls.http2` | `true` | Offer HTTP/2 via ALPN |
| `tls.http2_max_concurrent_streams` | `100` | Max parallel requests per HTTP/2 connection |
| `tls.handshake_timeout_secs` | `10` | Drop clients that do not finish the handshake in time |
| `tls.cert[].domains` | — (required) | SNI names: exact or `*.suffix` |
| `tls.cert[].cert` | — | PEM certificate chain, leaf first (required unless `acme = true`) |
| `tls.cert[].key` | — | PEM private key, PKCS#8 / PKCS#1 / SEC1 (required unless `acme = true`) |
| `tls.cert[].acme` | `false` | Obtain and renew this certificate automatically |
| `tls.cert[].default` | `false` | Use for clients whose SNI matches nothing |

### Route matching

1. The most specific **host** that matches wins: exact name, then wildcard
   (`*.example.com`, longest suffix first), then routes without `host`.
2. Inside that host, the **longest path prefix** wins. `/api` matches `/api`
   and `/api/users`, but not `/apix`.
3. There is no fallback to a less specific host: if `app.example.com` has
   routes but none match the path, the response is `404`.

### Route options

| Key | Applies to | Default | Description |
|---|---|---|---|
| `host` | all | any | Exact host or `*.suffix` |
| `path` | all | `/` | Path prefix |
| `proxy` | proxy | — | Upstream base URL (`http://` only); a path like `/v1` is prepended |
| `upstreams` | proxy | — | Several upstream base URLs, instead of `proxy` (see [Load balancing](#load-balancing)) |
| `balance` | proxy | `round_robin` | `round_robin`, `least_conn` or `ip_hash` |
| `max_fails` | proxy | `3` | Failed attempts in a row before an upstream is skipped (`0` = never) |
| `fail_timeout_secs` | proxy | `10` | How long a failed upstream is skipped |
| `rate_limit` | all | — | Per-client limit table, see [Rate limiting](#rate-limiting) |
| `strip_prefix` | all | `false` | Remove `path` before forwarding / file lookup |
| `preserve_host` | proxy | `false` | Send the client's `Host` instead of the upstream's |
| `timeout_secs` | proxy | `60` | Time to wait for the upstream response head |
| `root` | static | — | Directory to serve |
| `index` | static | `index.html` | File served for directory requests |

### Automatic certificates (ACME)

```toml
[server]
listen = "0.0.0.0:80"            # the CA connects here (HTTP-01)

[tls]
listen = "0.0.0.0:443"

[tls.acme]
agree_tos = true                 # accept the CA's terms of service
email = "admin@example.com"      # expiry / policy mails (recommended)
directory = "letsencrypt"        # or "letsencrypt-staging", or a URL
cache_dir = "/var/lib/ngirx/acme"

[[tls.cert]]
domains = ["example.com", "www.example.com"]
acme = true
default = true

[[tls.cert]]                     # file based certificates still work
domains = ["*.internal.example.com"]
cert = "/etc/ngirx/internal/fullchain.pem"
key = "/etc/ngirx/internal/privkey.pem"
```

- NgirX answers the CA's HTTP-01 challenges on `server.listen`, so every
  domain must resolve to this server and port 80 must reach that listener.
  Challenge requests are answered before routing, on any host.
- Until the first certificate arrives, HTTPS uses a self-signed stand-in so
  the listener can start. The issued certificate is swapped in without a
  restart.
- Certificates are renewed when less than a third of their lifetime is
  left (about 30 days before expiry for 90-day certificates; short-lived
  certificates are handled the same way). Checks run twice a day; failed
  orders are retried with back-off up to 6 hours.
- `cache_dir` holds the account key (`account.json`) and one directory per
  certificate (`fullchain.pem`, `privkey.pem`; keys are mode 0600). Keep it
  across restarts: CAs rate-limit new certificates.
- Test with `directory = "letsencrypt-staging"` first.
- Wildcard certificates need the DNS-01 challenge, which is not supported
  yet; use file-based certificates for those.

### Hot reload

Edit the config file, then send `SIGHUP`:

```sh
kill -HUP $(pidof ngirx)          # or: systemctl reload ngirx
```

NgirX re-reads the file, validates it, loads every certificate and only then
swaps the new routes and certificates in. New requests, including the next
request on an already open keep-alive connection, use the new config;
requests in flight finish with the old one. If anything is wrong (bad TOML,
missing certificate, key that does not match) the error is logged and the
old config keeps running. Renewed certificates (e.g. after `certbot renew`)
are picked up the same way.

Reloaded: `[[route]]`, `[compression]`, `log.access_log`, `[[tls.cert]]`,
`tls.http2`, `tls.handshake_timeout_secs`.
Need a restart: `server.listen`, `tls.listen` and turning TLS on or off (a
reload that changes these is refused), `server.workers`, the other
`server.*` timeouts, `tls.http2_max_concurrent_streams`, `log.level` /
`log.format`.

A systemd unit can wire this up with `ExecReload=/bin/kill -HUP $MAINPID`.

### WebSocket

Proxy routes pass HTTP/1.1 `Upgrade` requests (WebSocket, or anything else
using `Connection: upgrade`) to the upstream on a dedicated connection.
After the upstream answers `101 Switching Protocols`, bytes are copied both
ways until either side closes. Nothing to configure:

```toml
[[route]]
path = "/ws"
proxy = "http://127.0.0.1:3000"
```

`timeout_secs` applies to the upgrade handshake only, not to the open
tunnel. Over HTTP/2, browsers open a separate HTTP/1.1 connection for
WebSockets (NgirX does not advertise RFC 8441 extended CONNECT).

### Compression

```toml
[compression]
enabled = true         # default false
gzip = true
brotli = true          # preferred when the client accepts both
min_length = 1024      # skip smaller responses with a known length
gzip_level = 5         # 1-9
brotli_quality = 4     # 0-11; high values cost a lot of CPU
```

Applies to static files and proxied responses whose `Content-Type` is
text-like (HTML, CSS, JS, JSON, XML, SVG, plain text, wasm, fonts), when
the client sends a matching `Accept-Encoding` and the response is not
already encoded. Compressible responses always get
`Vary: Accept-Encoding`; strong `ETag`s become weak on compressed
responses. Compression streams in 8 KiB chunks and brotli uses a 256 KiB
window, so memory per response stays small even for large files. `HEAD`,
`204`, `206`, `304` and `Cache-Control: no-transform` responses are left
alone.

### Access log fields

`remote`, `method`, `proto` (`HTTP/1.1` or `HTTP/2.0`), `scheme` (`http` or
`https`), `host`, `path`, `status`, `bytes` (from `Content-Length`
when known), `latency_us` (time until the response head is ready), `route`,
`upstream`, `user_agent`.

## Project layout

| Crate | Purpose |
|---|---|
| [`crates/cli`](crates/cli) (`ngirx`) | Binary: argument parsing, logging, runtime, signals |
| [`crates/core`](crates/core) (`ngirx-core`) | Server, router, proxy, static files |
| [`crates/config`](crates/config) (`ngirx-config`) | TOML model and validation |
| [`crates/tls`](crates/tls) (`ngirx-tls`) | rustls server config, certificate loading, SNI resolver |

## Roadmap

Planned, roughly in priority order. Not built yet:

- [x] TLS termination (rustls) with SNI *(v0.2)*
- [x] HTTP/2 for clients via ALPN *(v0.2)*
- [ ] HTTPS upstreams and HTTP/2 to upstreams
- [ ] HTTP to HTTPS redirect
- [x] Hot config reload (SIGHUP) without dropping connections *(v0.2)*
- [x] WebSocket / `Upgrade` proxying *(v0.2)*
- [x] Response compression: gzip, brotli *(v0.2)*; zstd later
- [x] Load balancing across multiple upstreams, health checks *(v0.3)*
- [x] Rate limiting per client IP *(v0.3)*; trusted `X-Forwarded-For` later
- [x] Automatic certificates via ACME (Let's Encrypt), HTTP-01 *(v0.3)*; DNS-01 / TLS-ALPN-01 later
- [x] Prometheus metrics endpoint *(v0.3)*
- [ ] Range requests and ETags for static files

Ideas and feedback are welcome in [issues](https://github.com/lqviet45/ngirx/issues).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
