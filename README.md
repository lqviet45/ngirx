# NgirX

**A small, resource-friendly reverse proxy and static file server written in Rust.**

[![CI](https://github.com/lqviet45/ngirx/actions/workflows/ci.yml/badge.svg)](https://github.com/lqviet45/ngirx/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

> **Status: early development (v0.1).** NgirX is usable for experiments and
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

## Features (v0.1)

- HTTP/1.1 server with keep-alive, header read timeout and graceful shutdown
  (SIGTERM / Ctrl-C)
- Routing by **host** (exact or `*.example.com`) and **path prefix**
  (segment aware, longest match wins)
- **Reverse proxy** to HTTP/1.1 upstreams with connection pooling,
  `X-Forwarded-For` / `-Proto` / `-Host`, hop-by-hop header stripping,
  optional prefix stripping, `Host` preservation and per-route timeouts
  (502 / 504 on failure)
- **Static files** with index files, directory redirects, MIME types,
  `Last-Modified` / `If-Modified-Since`, `HEAD`, and path traversal +
  symlink-escape protection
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
| `proxy` | proxy | — | Upstream base URL (`http://` only in v0.1); a path like `/v1` is prepended |
| `strip_prefix` | all | `false` | Remove `path` before forwarding / file lookup |
| `preserve_host` | proxy | `false` | Send the client's `Host` instead of the upstream's |
| `timeout_secs` | proxy | `60` | Time to wait for the upstream response head |
| `root` | static | — | Directory to serve |
| `index` | static | `index.html` | File served for directory requests |

### Access log fields

`remote`, `method`, `host`, `path`, `status`, `bytes` (from `Content-Length`
when known), `latency_us` (time until the response head is ready), `route`,
`upstream`, `user_agent`.

## Project layout

| Crate | Purpose |
|---|---|
| [`crates/cli`](crates/cli) (`ngirx`) | Binary: argument parsing, logging, runtime, signals |
| [`crates/core`](crates/core) (`ngirx-core`) | Server, router, proxy, static files |
| [`crates/config`](crates/config) (`ngirx-config`) | TOML model and validation |
| [`crates/tls`](crates/tls) (`ngirx-tls`) | rustls helpers (groundwork for TLS termination) |

## Roadmap

Planned, roughly in priority order. Not built yet:

- [ ] TLS termination (rustls) and HTTPS upstreams
- [ ] HTTP/2 (client side and upstream)
- [ ] Hot config reload (SIGHUP) without dropping connections
- [ ] WebSocket / `Upgrade` proxying
- [ ] Response compression (gzip, brotli, zstd)
- [ ] Load balancing across multiple upstreams, health checks
- [ ] Rate limiting
- [ ] Automatic certificates via ACME (Let's Encrypt)
- [ ] Prometheus metrics endpoint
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
