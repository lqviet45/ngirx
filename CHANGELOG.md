# Changelog

All notable changes to NgirX are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may
change the config format; such changes are called out below.

## [Unreleased]

### Added

- `https://` upstreams. Certificates are verified against the system trust
  store, or `upstream_tls_ca`. `upstream_tls_verify = false` accepts any
  certificate (self-signed backends on loopback, like nginx's
  `proxy_ssl_verify off`); it must be set per route and is logged at
  startup. WebSocket upgrades and health checks work over TLS too.
- `request_headers` / `response_headers` per route, like `proxy_set_header`
  and `add_header ... always`: set, overwrite (also `X-Forwarded-*`) or
  remove (`""`) headers, with `$remote_addr`, `$host`, `$scheme`,
  `$server_port`, `$request_uri`, ... Response headers are added to error
  responses too.
- `max_body_kb` per route, like `client_max_body_size`: `413` for larger
  request bodies, also chunked ones.
- `status = 404` routes, like `return 404;`.
- `fallback = "/index.html"` for static routes, like
  `try_files $uri /index.html` (single-page apps).
- `$remote_addr` and `$server_port` in rewrite and redirect templates.

### Changed

- With `tls.redirect_http`, requests under `/.well-known/acme-challenge/`
  that NgirX does not answer itself are routed normally instead of being
  redirected, so certbot's webroot mode keeps working behind NgirX.

### Security

- `serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650: stack
  overflow on deeply nested input, and unchecked `RawValue`). NgirX parses
  JSON from the ACME server and in JSON logs. `pin-project-lite` 0.2.19
  replaces a yanked release.
- `cargo audit` also runs weekly, so advisories published after a merge
  are caught.

## [0.4.0] - 2026-12-01

First published release. It contains everything listed under 0.3.0,
which was prepared but never released, plus the changes below. No config
change is needed coming from 0.3.0.

### Added

- `include = ["sites/*.toml"]` pulls `[[route]]` tables from other files
  (paths relative to the including file, `*` / `?` in the file name,
  nested includes). Errors name the included file. Reload re-reads them.
- Regex rewrite rules per route (`[[route.rewrite]]`): internal rewrites or
  redirects, with capture groups and `$host`, `$request_uri`, ... variables.
- Redirect routes: `redirect = "https://example.com$request_uri"` with
  `redirect_code`.
- `[tls] redirect_http = true` sends all plain HTTP requests to HTTPS
  (ACME challenges excepted).
- `[route.basic_auth]`: HTTP Basic authentication from a bcrypt htpasswd
  file and/or inline users, `ngirx_auth_failed_total` metric, and
  `ngirx hash-password` to create hashes. Password checks are capped at
  one per CPU (`503` beyond), and `Authorization` is not passed upstream
  unless `pass_credentials = true`. Access logs gain a `user` field.
- Per-route IP rules: `access = ["allow 10.0.0.0/8", "deny all"]`, first
  match wins like nginx, `403` and `ngirx_access_denied_total`.
- `[route.cache]`: bounded in-memory response cache for proxy routes,
  honoring `Cache-Control` and `Vary: Accept-Encoding`, `X-Cache-Status`
  header and `ngirx_cache_requests_total`.
- `[[stream]]`: raw TCP and UDP forwarding with round robin upstreams,
  failover on connect errors, idle timeouts and IP rules.
- gRPC proxying: `upstream_http2 = true` talks h2c to upstreams with
  trailers passed through; `[server] h2c = true` accepts cleartext HTTP/2
  next to HTTP/1.1.

### Security

- `Upgrade: h2c` requests are no longer passed to upstreams (they are
  forwarded as plain requests without `Upgrade` / `HTTP2-Settings`). An
  upstream that accepted the upgrade let a client send HTTP/2 requests for
  any path past routing, `basic_auth`, `access` and rate limits
  ("h2c smuggling").

## [0.3.0]

Prepared as the first release but not published; see 0.4.0.

### Serving

- HTTP/1.1 server with keep-alive, header read timeout and graceful shutdown
  on SIGTERM / Ctrl-C.
- HTTPS with rustls (TLS 1.2 / 1.3) on a second listener, several
  certificates chosen by SNI (exact, `*.example.com` or default).
- HTTP/2 over TLS via ALPN, with a per-connection stream limit.
- Automatic certificates via ACME (Let's Encrypt or another CA) with the
  HTTP-01 challenge, renewed in the background without a restart.
- Static files with index files, directory redirects, MIME types,
  `Last-Modified` / `If-Modified-Since`, `HEAD`, and path traversal and
  symlink escape protection.
- gzip and brotli response compression for text-like content (off by
  default).

### Proxying

- Routing by host (exact or wildcard) and path prefix, longest match wins.
- Reverse proxy to HTTP/1.1 upstreams with connection pooling,
  `X-Forwarded-*` headers, prefix stripping, `Host` preservation and
  per-route timeouts.
- Load balancing across several upstreams (`round_robin`, `least_conn`,
  `ip_hash`), passive failure detection, one retry for bodyless safe
  requests, and optional active health checks.
- WebSocket and other HTTP/1.1 `Upgrade` proxying.
- Per-route rate limiting by client IP (token bucket, `429` with
  `Retry-After`), with bounded memory.

### Operations

- Strict TOML config: unknown keys and conflicting options are errors.
  `ngirx check` validates a config and loads its certificates.
- Hot reload on SIGHUP: routes, compression and certificates are swapped
  without dropping connections; a broken config is rejected and the running
  one stays.
- Prometheus metrics on a separate listener.
- Structured access logs as text or JSON.
- Release binaries for Linux (static, x86_64 and aarch64) and macOS, and a
  multi-arch Docker image on GHCR.

[Unreleased]: https://github.com/lqviet45/ngirx/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/lqviet45/ngirx/releases/tag/v0.4.0
