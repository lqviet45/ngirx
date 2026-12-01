# NgirX

**A small, resource-friendly reverse proxy and static file server written in Rust.**

[![CI](https://github.com/lqviet45/ngirx/actions/workflows/ci.yml/badge.svg)](https://github.com/lqviet45/ngirx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/lqviet45/ngirx)](https://github.com/lqviet45/ngirx/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

NgirX puts your apps and static sites behind one port, with automatic
HTTPS, in a single static binary of about 8 MB that idles at about 4 MB of
memory. It is built for the common case on a small VPS, where nginx works
but its config and footprint are more than you need.

```toml
[server]
listen = "0.0.0.0:80"

[tls]
listen = "0.0.0.0:443"

[tls.acme]
agree_tos = true
email = "admin@example.com"

[[tls.cert]]
domains = ["example.com", "api.example.com"]
acme = true

[[route]]
host = "api.example.com"
proxy = "http://127.0.0.1:3000"

[[route]]
host = "example.com"
root = "/var/www/example.com"
```

> **Status: 0.4, early.** NgirX works for small deployments and is covered
> by end-to-end tests, but it is young and not battle tested yet. The config
> format may change before 1.0; changes are listed in the
> [changelog](CHANGELOG.md).

## Features

- **Reverse proxy** with connection pooling, `X-Forwarded-*` headers,
  prefix stripping and per-route timeouts
- **Load balancing** (`round_robin`, `least_conn`, `ip_hash`) with passive
  failure detection, safe retries and active health checks
- **HTTPS** with rustls (TLS 1.2 / 1.3), several certificates by SNI, and
  **HTTP/2** via ALPN
- **Automatic certificates** from Let's Encrypt (ACME HTTP-01), renewed in
  the background
- **Static files** with index files, MIME types, conditional requests and
  path traversal protection
- **WebSocket** proxying, nothing to configure, and **gRPC** (HTTP/2 to
  upstreams, trailers, optional h2c listener)
- **Rewrites and redirects** with regex rules, redirect routes and a
  one-line HTTP to HTTPS redirect
- **gzip / brotli** compression, streamed with bounded memory
- **Rate limiting** per client IP and route, `429` with `Retry-After`
- **TCP / UDP forwarding** (`[[stream]]`) for databases, DNS, game
  servers
- **Response cache** in memory, bounded per route, honoring
  `Cache-Control`
- **Basic auth** per route with bcrypt htpasswd files, and IP
  `allow` / `deny` rules
- **Hot reload** on `SIGHUP` without dropping connections; a broken config
  is rejected and the running one stays
- **Prometheus metrics** on a separate listener
- **Structured access logs** as text or JSON
- **Strict config**: unknown keys are errors, `ngirx check` validates
  everything including certificates; split it into files with `include`

Why another proxy? Memory safety on the whole request path (safe Rust on
[tokio](https://tokio.rs), [hyper](https://hyper.rs) and
[rustls](https://github.com/rustls/rustls), no C parsing untrusted input),
predictable resource use (one process, a configurable number of threads),
and a config you can read in one go.

## Install

**Prebuilt binary** (Linux x86_64 / aarch64, fully static; macOS):

```sh
VERSION=0.4.0 TARGET=x86_64-unknown-linux-musl
curl -fLO "https://github.com/lqviet45/ngirx/releases/download/v$VERSION/ngirx-$VERSION-$TARGET.tar.gz"
tar xzf "ngirx-$VERSION-$TARGET.tar.gz"
sudo install -m 0755 "ngirx-$VERSION-$TARGET/ngirx" /usr/local/bin/ngirx
```

**Docker** (amd64, arm64, non-root):

```sh
docker run -p 8080:8080 ghcr.io/lqviet45/ngirx
```

**From source** (Rust 1.88+):

```sh
cargo install --locked --git https://github.com/lqviet45/ngirx ngirx
```

Then:

```sh
ngirx --config ngirx.toml check   # validate
ngirx --config ngirx.toml         # run
```

[Getting started](docs/getting-started.md) walks through a first setup,
including checksum verification.

## Documentation

- [Getting started](docs/getting-started.md)
- [Configuration reference](docs/configuration.md)
- [HTTPS and certificates](docs/tls.md)
- [Deployment](docs/deployment.md): systemd, Docker, firewall
- [Operations](docs/operations.md): reload, logs, metrics, upgrades
- [Coming from nginx](docs/migrating-from-nginx.md)

## Roadmap

Done:

- [x] TLS with SNI, HTTP/2 for clients *(0.2)*
- [x] Hot reload, WebSocket, gzip / brotli *(0.2)*
- [x] Load balancing and health checks, rate limiting *(0.3)*
- [x] Prometheus metrics, automatic certificates via ACME HTTP-01 *(0.3)*
- [x] `include`, rewrites and redirects, HTTP to HTTPS redirect, basic auth, IP allow / deny, response cache, TCP / UDP streams, gRPC *(0.4)*
- [x] HTTPS to upstreams, request / response header rules, request body limit, SPA fallback, `status` routes *(unreleased)*

Planned, roughly in priority order:

- [ ] Trusted `X-Forwarded-For` from known proxies (for rate limits behind a CDN)
- [ ] Range requests and `ETag` for static files
- [ ] HTTP/2 over TLS to upstreams (`grpcs://`)
- [ ] zstd compression, pre-compressed static assets
- [ ] ACME DNS-01 (wildcard certificates) and TLS-ALPN-01

Ideas and feedback are welcome in
[issues](https://github.com/lqviet45/ngirx/issues).

## Project layout

| Crate | Purpose |
|---|---|
| [`crates/cli`](crates/cli) (`ngirx`) | Binary: arguments, logging, runtime, signals |
| [`crates/core`](crates/core) (`ngirx-core`) | Server, router, proxy, load balancing, static files, metrics |
| [`crates/config`](crates/config) (`ngirx-config`) | TOML model and validation |
| [`crates/tls`](crates/tls) (`ngirx-tls`) | rustls config, certificates, SNI, ACME |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: see
[SECURITY.md](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.
