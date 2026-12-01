# Configuration reference

NgirX is configured with one TOML file, passed with `--config` (or
`NGIRX_CONFIG`, default `ngirx.toml`). The file is validated strictly:
unknown keys, wrong types and conflicting options are errors, reported with
the route they belong to. `ngirx check` runs the same validation and also
loads every certificate.

A complete, commented example is in
[`examples/ngirx.toml`](../examples/ngirx.toml).

- [Sections](#sections)
- [Splitting the config: `include`](#splitting-the-config-include)
- [`[server]`](#server)
- [`[log]`](#log)
- [`[[route]]`](#route)
  - [Route matching](#route-matching)
  - [Proxy routes](#proxy-routes)
  - [Load balancing](#load-balancing)
  - [Rate limiting](#rate-limiting)
  - [Static routes](#static-routes)
  - [WebSocket](#websocket)
  - [gRPC](#grpc)
  - [Rewrites and redirects](#rewrites-and-redirects)
  - [Basic authentication](#basic-authentication)
  - [IP access rules](#ip-access-rules)
  - [Response cache](#response-cache)
  - [Header rules](#header-rules)
  - [Request body limit](#request-body-limit)
  - [Status routes](#status-routes)
- [`[[stream]]`: TCP and UDP](#stream-tcp-and-udp)
- [`[compression]`](#compression)
- [`[metrics]`](#metrics)
- [`[tls]`](#tls)
- [What a reload changes](#what-a-reload-changes)

## Sections

| Section | Required | Purpose |
|---|---|---|
| `[server]` | no | Plain HTTP listener, worker threads, timeouts |
| `[log]` | no | Log level, format, access log |
| `[[route]]` | at least one route or stream | Where HTTP requests go |
| `[[stream]]` | no | Raw TCP / UDP forwarding |
| `[compression]` | no | gzip / brotli responses |
| `[metrics]` | no | Prometheus endpoint on its own listener |
| `[tls]` | no | HTTPS listener, certificates, ACME |

Durations are whole seconds and their keys end in `_secs`.

## Splitting the config: `include`

Like nginx's `include`, routes can live in separate files, for example one
file per site:

```toml
# /etc/ngirx/ngirx.toml
include = ["sites/*.toml"]   # must come before the first [section]

[server]
listen = "0.0.0.0:80"
```

```toml
# /etc/ngirx/sites/blog.toml
[[route]]
host = "blog.example.com"
proxy = "http://127.0.0.1:2368"
```

- Paths are relative to the file that lists them. `*` and `?` are allowed in
  the file name only (`sites/*.toml`, not `*/site.toml`). Matches are read
  in name order; hidden files (`.name`) and names that are not valid
  UTF-8 are skipped.
- A pattern that matches nothing is fine (an empty `sites/` directory). A
  path without wildcards must exist.
- Included files may contain only `[[route]]` tables and their own
  `include` (nested up to 8 levels). Each file may be included once:
  overlapping patterns, two files including the same one, or a cycle are
  errors. A wildcard that matches the main config file itself skips it.
  Global sections such as `[server]` or `[tls]` stay in the main file.
- Routes from included files come after the main file's routes, but order
  does not affect matching (see [Route matching](#route-matching)).
- Errors name the file and the route's position in it, e.g.
  `in /etc/ngirx/sites/blog.toml: route #0: ...`.
- `SIGHUP` re-reads every included file, so adding a site is: drop a file
  into `sites/`, run `ngirx check`, reload.

## `[server]`

```toml
[server]
listen = "0.0.0.0:8080"
workers = 2
shutdown_timeout_secs = 30
header_read_timeout_secs = 30
```

| Key | Default | Description |
|---|---|---|
| `listen` | `"0.0.0.0:8080"` | Address and port of the plain HTTP listener. Use `"[::]:80"` for IPv6 (dual-stack where the OS allows it). |
| `workers` | `0` | Worker threads. `0` means one per CPU core. On a small VPS, 1 or 2 is plenty. |
| `shutdown_timeout_secs` | `30` | On SIGTERM / Ctrl-C, how long to wait for requests in flight before exiting. |
| `header_read_timeout_secs` | `30` | Time a client has to send the request headers. Protects against slow clients holding connections. |
| `h2c` | `false` | Also accept cleartext HTTP/2 (prior knowledge) on `listen`, e.g. for gRPC clients without TLS. HTTP/1.1 keeps working. |

## `[log]`

```toml
[log]
level = "info"
format = "json"
access_log = true
```

| Key | Default | Description |
|---|---|---|
| `level` | `"info"` | A [`tracing` filter](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html): `info`, `debug`, or per target like `ngirx=debug,info`. The `RUST_LOG` environment variable wins when set. |
| `format` | `"text"` | `text` (one readable line per event) or `json` (one object per line, for Loki, Vector, Elasticsearch...). |
| `access_log` | `true` | One event per request on the `ngirx::access` target. |

Access log fields: `remote`, `method`, `proto` (`HTTP/1.1` or `HTTP/2.0`),
`scheme` (`http` or `https`), `host`, `path`, `status`, `bytes` (from
`Content-Length` when known), `latency_us` (time until the response head is
ready), `route`, `upstream`, `user_agent`.

To keep access logs out of the main log, filter by target, for example
`level = "info,ngirx::access=off"`.

## `[[route]]`

Each `[[route]]` table is one route. A route either **proxies** (`proxy` or
`upstreams`), **serves files** (`root`), **redirects** (`redirect`) or
answers with a fixed **status** (`status`).

| Key | Applies to | Default | Description |
|---|---|---|---|
| `host` | all | any host | Exact host (`example.com`) or wildcard (`*.example.com`). Omit or `"*"` for any host. |
| `path` | all | `"/"` | Path prefix, matched on whole segments. |
| `strip_prefix` | all | `false` | Remove `path` from the request path before forwarding or looking up the file. |
| `rate_limit` | all | none | Per-client limit, see [Rate limiting](#rate-limiting). |
| `access` | all | none | `allow` / `deny` rules by client IP, see [IP access rules](#ip-access-rules). |
| `basic_auth` | all | none | Username / password, see [Basic authentication](#basic-authentication). |
| `response_headers` | all | none | Headers set on every response, see [Header rules](#header-rules). |
| `max_body_kb` | all | no limit | Largest request body, see [Request body limit](#request-body-limit). |
| `proxy` | proxy | | One upstream base URL, `http://host:port[/base/path]`. |
| `upstreams` | proxy | | Several upstream base URLs, instead of `proxy`. |
| `balance` | proxy | `"round_robin"` | `round_robin`, `least_conn` or `ip_hash`. |
| `max_fails` | proxy | `3` | Connect errors or timeouts in a row before an upstream is skipped. `0` disables this. |
| `fail_timeout_secs` | proxy | `10` | How long a failed upstream is skipped. |
| `cache` | proxy | none | In-memory response cache, see [Response cache](#response-cache). |
| `health_check` | proxy | none | Active health checks, see [Load balancing](#load-balancing). |
| `upstream_http2` | proxy | `false` | Talk to the upstreams over cleartext HTTP/2 (h2c). Needed for gRPC. |
| `upstream_tls_verify` | proxy | `true` | Check the certificate of `https://` upstreams. See [HTTPS upstreams](#https-upstreams). |
| `upstream_tls_ca` | proxy | system store | PEM file with the CAs trusted for `https://` upstreams. |
| `request_headers` | proxy | none | Headers set on the request to the upstream, see [Header rules](#header-rules). |
| `preserve_host` | proxy | `false` | Send the client's `Host` header instead of the upstream's. |
| `timeout_secs` | proxy | `60` | Time to wait for the upstream's response head. |
| `rewrite` | all | none | Regex rewrite / redirect rules, see [Rewrites and redirects](#rewrites-and-redirects). |
| `redirect` | redirect | | Answer every request with a redirect to this URL. |
| `redirect_code` | redirect | `301` | `301`, `302`, `303`, `307` or `308`. |
| `status` | status | | Answer every request with this status, see [Status routes](#status-routes). |
| `root` | static | | Directory to serve. |
| `index` | static | `"index.html"` | File served for a directory. |
| `fallback` | static | none | File (path under `root`) served when the requested file does not exist, e.g. `"/index.html"` for a single-page app. |

### Route matching

1. The most specific **host** that matches wins: an exact name first, then
   wildcards (longest suffix first), then routes without `host`.
   `*.example.com` matches `a.example.com` and `a.b.example.com`, but not
   `example.com` itself.
2. Within that host, the **longest path prefix** wins. `/api` matches
   `/api` and `/api/users`, but not `/apix`.
3. There is no fallback to a less specific host: if `app.example.com` has
   routes but none matches the path, the answer is `404`.

Two routes with the same host and path are an error.

### Proxy routes

```toml
[[route]]
path = "/api"
proxy = "http://127.0.0.1:3000/v1"
strip_prefix = true      # /api/users -> http://127.0.0.1:3000/v1/users
timeout_secs = 30
```

- The upstream URL is `http://` or `https://` (see
  [HTTPS upstreams](#https-upstreams)). A path in it (`/v1`) is put in front
  of the forwarded path. Host names are resolved with the system resolver,
  so Docker service names work.
- NgirX adds `X-Forwarded-For` (appending to an existing one),
  `X-Forwarded-Proto` and `X-Forwarded-Host` (kept when the client sent
  one), and removes hop-by-hop headers (`Connection`, `Keep-Alive`, `TE`,
  `Transfer-Encoding`, `Upgrade`, and any header named in `Connection`).
  When the upstream trusts these headers (rate limits by client IP, or
  links built from `X-Forwarded-Host` as Keycloak does), overwrite them
  with [`request_headers`](#header-rules) so clients cannot forge them.
- Upstream connections are pooled and reused.
- Upstreams are reached over HTTP/1.1, also for clients on HTTP/2.
- A connection failure gives `502 Bad Gateway`; no response head within
  `timeout_secs` gives `504 Gateway Timeout`.
- Responses are streamed, not buffered. Upstream response headers up to
  about 400 KB in total (100 headers) are accepted, so large `Set-Cookie`
  headers need no tuning.

#### HTTPS upstreams

```toml
[[route]]
host = "api.example.com"
proxy = "https://10.0.0.5:8443"
# upstream_tls_ca = "/etc/ngirx/internal-ca.pem"   # instead of the system CAs

[[route]]
host = "wso2.example.com"
proxy = "https://127.0.0.1:9443"   # self-signed certificate on loopback
upstream_tls_verify = false
```

- The certificate must be valid for the host in the URL (a name, or an IP
  address in the certificate's IP SANs) and chain to a CA from the system
  trust store (`/etc/ssl/certs`), or from `upstream_tls_ca` when set.
- `upstream_tls_verify = false` accepts any certificate. The traffic is
  still encrypted, but anyone who can intercept it can pose as the
  upstream. Use it only for backends on loopback or a trusted private
  network that have nothing but a self-signed certificate (nginx does not
  verify by default; NgirX does, so this is an explicit choice per route).
  NgirX logs a warning for every such route at startup and reload.
- TLS 1.2 and 1.3; no SNI is sent for IP addresses. Upstreams are reached
  over HTTP/1.1. WebSocket upgrades and health checks use TLS as well.
- `upstream_http2` (gRPC) needs `http://` upstreams for now.

### Load balancing

```toml
[[route]]
host = "api.example.com"
upstreams = ["http://10.0.0.11:3000", "http://10.0.0.12:3000", "http://10.0.0.13:3000"]
balance = "least_conn"
max_fails = 3
fail_timeout_secs = 10

[route.health_check]
path = "/healthz"
interval_secs = 10
timeout_secs = 2
unhealthy_threshold = 2
healthy_threshold = 1
```

Policies:

- `round_robin` takes turns.
- `least_conn` picks the upstream with the fewest requests waiting for a
  response head.
- `ip_hash` keeps a client IP on the same upstream while it is up, and
  moves it to another one while it is down.

Failure handling:

- **Passive checks** are always on: `max_fails` connect errors or timeouts
  in a row take an upstream out of rotation for `fail_timeout_secs`. HTTP
  error statuses (500, 503...) do not count; the upstream answered.
- **Retry**: when an upstream cannot be connected to, a `GET`, `HEAD` or
  `OPTIONS` request without a body is sent once to another upstream.
  Other requests are never replayed, because repeating them may not be
  safe.
- **Active checks** (`[route.health_check]`) send `GET <path>` to every
  upstream on their own schedule. A 2xx or 3xx answer is healthy. An
  upstream that fails `unhealthy_threshold` checks in a row gets no traffic
  until it passes `healthy_threshold` checks in a row.
- If every upstream is down, requests are still spread over all of them
  rather than refused outright.
- Health state starts fresh (everything up) after a config reload.

| `health_check` key | Default | Description |
|---|---|---|
| `path` | required | Path to request, e.g. `/healthz` |
| `interval_secs` | `10` | Time between checks |
| `timeout_secs` | `2` | Time to wait for an answer |
| `unhealthy_threshold` | `2` | Failed checks in a row before an upstream is down |
| `healthy_threshold` | `1` | Passed checks in a row before it is up again |

### Rate limiting

```toml
[[route]]
path = "/login"
proxy = "http://127.0.0.1:3000"

[route.rate_limit]
requests_per_second = 1
burst = 5
max_clients = 100000
```

| `rate_limit` key | Default | Description |
|---|---|---|
| `requests_per_second` | required | Sustained rate per client. Fractions are allowed (`0.5` = one every 2 seconds). |
| `burst` | 2 x rate, at least 1 | Requests a client may send at once. |
| `max_clients` | `100000` | Clients tracked for this route; bounds memory. |

Each client gets a token bucket per route: up to `burst` requests at once,
refilled at `requests_per_second`. A request without a token gets
`429 Too Many Requests` with a `Retry-After` header, and never reaches the
upstream or the disk.

Clients are identified by the TCP peer address. IPv6 addresses are grouped
by /64, since one client usually owns a whole /64. When `max_clients` is
reached, idle clients (whose bucket is full again) are forgotten first,
then the least recently seen. Buckets start fresh after a config reload.

> Behind a CDN or another proxy, every request comes from that proxy's
> addresses and they share one bucket. Trusting `X-Forwarded-For` from
> known proxies is planned.

### Static routes

```toml
[[route]]
host = "example.com"
root = "/var/www/example.com"
index = "index.html"
```

- `GET` and `HEAD` only; other methods get `405`.
- A directory request serves its `index` file. A directory requested
  without a trailing slash is redirected to the same path with one.
- `Content-Type` comes from the file extension. `Last-Modified` is sent and
  `If-Modified-Since` answered with `304`.
- Paths with `..`, encoded separators or NUL bytes are refused, and
  symbolic links that point outside `root` are not followed.
- Files are streamed; small files are read in one go.
- `fallback = "/index.html"` serves that file (with status `200`) for any
  path that does not exist, like nginx's `try_files $uri /index.html`, so a
  single-page app can handle its own URLs. Existing files and directories
  are served as usual; a missing fallback file gives `404`.

### WebSocket

Proxy routes pass HTTP/1.1 `Upgrade` requests (WebSocket, or anything else
using `Connection: upgrade`) to the upstream on a dedicated connection.
After the upstream answers `101 Switching Protocols`, bytes are copied both
ways until either side closes. An upgrade to `h2c` is never passed on (it
would let clients reach any upstream path past routing and access rules);
such requests are forwarded as plain requests. Nothing to configure:

```toml
[[route]]
path = "/ws"
proxy = "http://127.0.0.1:3000"
```

`timeout_secs` applies to the upgrade handshake only, not to the open
connection. Over HTTP/2, browsers open a separate HTTP/1.1 connection for
WebSockets (NgirX does not offer RFC 8441 extended CONNECT).

### gRPC

gRPC runs over HTTP/2 with trailers. NgirX proxies it when the route talks
HTTP/2 to the backend:

```toml
[server]
h2c = true                # only for clients without TLS

[[route]]
host = "api.example.com"
proxy = "http://127.0.0.1:50051"
upstream_http2 = true     # h2c to the gRPC server
timeout_secs = 3600       # time to the response head; streams may run longer
```

- Clients reach NgirX over HTTPS (HTTP/2 via ALPN, the usual case) or, with
  `server.h2c = true`, over cleartext HTTP/2 on the plain listener.
- Upstreams are reached over cleartext HTTP/2 with prior knowledge; one
  connection per upstream carries many calls. HTTP/2 over TLS to
  upstreams is not supported yet.
- `te: trailers` is passed on and response trailers (`grpc-status`,
  `grpc-message`) come back unchanged; unary and streaming calls work.
- `timeout_secs` limits the wait for the response headers only.
- Load balancing, health checks (they use HTTP/1.1 `GET`, so point them at
  an HTTP endpoint or leave them off), rate limits, IP rules and basic
  auth apply as for other routes. The cache never stores gRPC calls (they
  are `POST`).

### Rewrites and redirects

A **redirect route** answers every request it matches with a redirect, like
nginx's `return 301 ...`:

```toml
[[route]]
host = "www.example.com"
redirect = "https://example.com$request_uri"
# redirect_code = 301   # 301 (default), 302, 303, 307 or 308
```

**Rewrite rules** change the path of a request before the route handles
it, or turn it into a redirect, like nginx's `rewrite`. Rules are tried in
order and the first match wins:

```toml
[[route]]
path = "/"
proxy = "http://127.0.0.1:3000"

# Internal rewrite: the upstream gets /v2/users?page=2 for /api/v1/users?page=2.
[[route.rewrite]]
match = "^/api/v1/(.*)$"
to = "/v2/$1"

# Redirect: an absolute URL redirects with 302 unless `redirect` is set.
[[route.rewrite]]
match = "^/blog/(?P<slug>[a-z0-9-]+)/?$"
to = "https://blog.example.com/posts/${slug}"
redirect = 301
```

| `[[route.rewrite]]` key | Default | Description |
|---|---|---|
| `match` | required | Regex matched against the request path (without the query, still percent-encoded). |
| `to` | required | New path or URL. An internal rewrite must start with `/`, `$uri` or `$request_uri`; one starting with `http://`, `https://` or `$scheme` is a URL. |
| `redirect` | none | Redirect with this status instead of rewriting. A `to` starting with `http://` or `https://` always redirects, with `302` if unset. |

- `to` and `redirect` can use capture groups (`$1`, `${1}`, `${name}`) and
  the variables `$scheme`, `$host` (no port), `$request_uri` (path and
  query as received), `$uri` (path) and `$query` (also `$args`). Write `$$`
  for a literal `$`. Unknown variables and missing groups are config
  errors.
- The request's query string is kept. When `to` has its own `?query`, the
  original query is appended after `&`. A `to` ending in a bare `?` drops
  the original query (as in nginx).
- An internally rewritten path is used as is: `strip_prefix` does not apply
  to it, and the request stays on the same route (no second route lookup).
- The regex syntax is that of the Rust
  [`regex-lite`](https://docs.rs/regex-lite) crate: like Perl/PCRE
  without look-around and backreferences; `\d`, `\w` and `\s` are ASCII only.

### Basic authentication

`[route.basic_auth]` asks for a username and password (HTTP Basic auth,
like nginx's `auth_basic`):

```toml
[[route]]
path = "/admin"
proxy = "http://127.0.0.1:9000"

[route.basic_auth]
realm = "Admin"                       # shown in the browser prompt
htpasswd = "/etc/ngirx/admin.htpasswd"
# users = ["alice:$2y$10$..."]        # inline entries, in addition to the file
```

| `[route.basic_auth]` key | Default | Description |
|---|---|---|
| `realm` | `"Restricted"` | Name shown in the login prompt. No quotes or backslashes. |
| `htpasswd` | none | File with `user:hash` lines; `#` comments and blank lines are skipped. |
| `users` | `[]` | Inline `user:hash` entries. |
| `pass_credentials` | `false` | Pass the `Authorization` header on to the upstream. By default it is removed after a successful check. |

- Only **bcrypt** hashes are accepted. Create one with
  `htpasswd -nB alice` (from `apache2-utils`) or
  `echo 'the password' | ngirx hash-password` (prints the hash; prefix it
  with `alice:`). Old MD5 (`$apr1$`), SHA-1 and crypt hashes are refused at
  load time.
- The file is read at startup, by `ngirx check` and on every reload: edit
  it, then reload.
- Wrong or missing credentials get `401` with `WWW-Authenticate`, counted in
  `ngirx_auth_failed_total`. Combine with [`rate_limit`](#rate-limiting) to
  slow down password guessing.
- bcrypt checks are slow on purpose; NgirX runs them off the request
  threads and remembers credentials that passed (as a SHA-256 digest, at
  most 1024 per route, forgotten on reload), so logged-in clients do not
  pay the cost on every request.
- At most one password check per CPU core runs at a time, across all
  routes. Beyond that, requests needing a check get `503` with
  `Retry-After: 1`, so password guessing cannot eat all the CPU. Unknown
  user names cost the same as wrong passwords, so timing does not reveal
  which names exist.
- As with nginx, the rewrite and redirect rules of the route run before
  the password check. The user name appears as `user` in the access log.
- Basic auth sends the password with every request: use it over HTTPS.

### IP access rules

`access` allows or denies clients by IP address, like nginx's `allow` and
`deny`:

```toml
[[route]]
path = "/admin"
proxy = "http://127.0.0.1:9000"
access = ["deny 10.0.0.13", "allow 10.0.0.0/8", "allow 2001:db8::/32", "deny all"]
```

- Each rule is `allow <range>` or `deny <range>`, where the range is a
  single address (`192.0.2.7`, `::1`), a CIDR range (`10.0.0.0/8`) or
  `all`. A range with host bits set (`10.0.0.1/8`) is an error.
- Rules are tried in order and the **first match decides**. A client that
  no rule matches is allowed, so end with `deny all` for an allow list.
- Refused clients get `403`, counted in `ngirx_access_denied_total`.
- The address is the TCP peer. Behind a CDN or another proxy that is the
  proxy's address (trusted `X-Forwarded-For` is on the roadmap).
  IPv4-mapped IPv6 addresses (`::ffff:192.0.2.7`) match IPv4 rules.
- Order of checks for a route: rate limit, rewrites and redirects, IP
  rules, basic auth. As in nginx, a client must pass both IP rules and
  basic auth when a route has both.

### Response cache

`[route.cache]` keeps upstream responses in memory, like a small
`proxy_cache` without the disk:

```toml
[[route]]
host = "blog.example.com"
proxy = "http://127.0.0.1:2368"

[route.cache]
ttl_secs = 60        # when the upstream sends no max-age
max_size_mb = 16     # memory cap for this route
max_entry_kb = 1024  # bigger responses are not stored
```

| `[route.cache]` key | Default | Description |
|---|---|---|
| `ttl_secs` | `60` | Freshness when the upstream sends no `Cache-Control: s-maxage` / `max-age`. |
| `max_size_mb` | `16` | Memory cap for this route's entries; the oldest are dropped first. |
| `max_entry_kb` | `1024` | Responses larger than this pass through without being stored. |
| `cache_with_cookies` | `false` | Also cache requests that carry `Cookie`. Only enable it if the app marks personalized responses `Cache-Control: private`. |

What is cached:

- `GET` and `HEAD` requests (a `HEAD` is answered from a cached `GET`),
  keyed by scheme, host, path and query **after** rewrites. Requests with
  `Authorization`, `Cookie` (unless `cache_with_cookies = true`), `Range`,
  `Upgrade` or `Cache-Control: no-cache / no-store`, and URLs longer than
  2048 bytes, bypass the cache.
- Responses with status 200, 301, 308, 404 or 410 and no `Set-Cookie`.
  `Cache-Control: private`, `no-store`, `no-cache` or `max-age=0` are not
  stored. `Vary: Accept-Encoding` is handled (one entry per encoding);
  any other `Vary` is not cached.
- `s-maxage` wins over `max-age`, which wins over `ttl_secs`. `Expires`
  is ignored.

Behavior:

- The body streams to the client while it is copied; only a complete body
  is stored.
- Every response gets `X-Cache-Status: HIT`, `MISS` or `BYPASS`; hits
  carry `Age`. Counts are in `ngirx_cache_requests_total{route,result}`.
- The cache lives in memory and is emptied on reload and restart. There is
  no purge API yet: reload to clear it.
- Concurrent misses for the same URL all go to the upstream (no request
  collapsing), and stale entries are not served when the upstream is down.
- Unlike nginx, requests with cookies bypass the cache by default, so a
  page personalized from a session cookie is never served to someone
  else. With `cache_with_cookies = true`, make sure the app sends
  `Cache-Control: private` (or `Set-Cookie`) on personalized responses.

### Header rules

`request_headers` sets headers on the request sent to the upstream (like
nginx's `proxy_set_header`); `response_headers` sets headers on every
response of the route (like `add_header ... always`):

```toml
[[route]]
host = "auth.example.com"
proxy = "http://127.0.0.1:8080"
preserve_host = true

[route.request_headers]
"X-Forwarded-For" = "$remote_addr"     # overwrite, never append
"X-Forwarded-Host" = "$host"
"X-Forwarded-Port" = "$server_port"
"X-Real-IP" = "$remote_addr"
"X-Debug" = ""                         # remove what the client sent

[route.response_headers]
"Strict-Transport-Security" = "max-age=31536000"
"X-Content-Type-Options" = "nosniff"
"X-Powered-By" = ""                    # hide the upstream's
```

- A rule sets (replaces) the header. An empty value removes it.
- Request rules run after NgirX's own `X-Forwarded-*` headers, so they can
  overwrite them. `Host` is set with `preserve_host` instead.
- Response rules apply to every response of the route, also redirects,
  `401` / `403` / `413` / `429` and `502` / `504` answers from NgirX, and
  cache hits. They run before compression.
- Values may use `$remote_addr` (client IP), `$host` (request host without
  the port), `$scheme`, `$server_port` (port of the listener that took the
  request), `$request_uri`, `$uri` and `$query`. `$$` is a literal `$`. A
  value that is not a valid header after expansion is skipped.
- Headers that belong to the connection or the body framing
  (`Connection`, `Transfer-Encoding`, `Content-Length`, `Upgrade`, `TE`,
  ...) and `Content-Encoding` on responses cannot be set.
- Rules are per route. For headers on a whole site (nginx `server`
  level), repeat them on each of the site's routes.

### Request body limit

`max_body_kb` caps the request body, like nginx's `client_max_body_size`:

```toml
[[route]]
path = "/api"
proxy = "http://127.0.0.1:3000"
max_body_kb = 6144    # 6 MB
```

- A request whose `Content-Length` is larger gets `413 Payload Too Large`
  before anything reaches the upstream.
- A body without `Content-Length` (chunked) is cut off as soon as it goes
  over the limit, the upstream request is aborted and the client gets
  `413`. This does not count as an upstream failure.
- Without `max_body_kb` there is no limit (unlike nginx, whose default is
  1 MB). Bodies are streamed, so a large upload does not use memory.

### Status routes

`status` answers every request of the route with that status and a short
text body, like nginx's `return 404;`:

```toml
# Keep the admin console off the internet.
[[route]]
host = "auth.example.com"
path = "/admin"
status = 404
```

Any status from 200 to 599 except 3xx (use `redirect` for those). The
answer comes after rewrite rules and before IP rules and basic auth.

## `[compression]`

```toml
[compression]
enabled = true
gzip = true
brotli = true
min_length = 1024
gzip_level = 5
brotli_quality = 4
```

| Key | Default | Description |
|---|---|---|
| `enabled` | `false` | Turn compression on. |
| `gzip` | `true` | Offer gzip. |
| `brotli` | `true` | Offer brotli; preferred when the client accepts both. |
| `min_length` | `1024` | Skip responses smaller than this, when their length is known. |
| `gzip_level` | `5` | 1 (fast) to 9 (small). |
| `brotli_quality` | `4` | 0 to 11. High values cost a lot of CPU. |

Applies to static files and proxied responses whose `Content-Type` is
text-like (HTML, CSS, JS, JSON, XML, SVG, plain text, wasm, fonts), when
the client sends a matching `Accept-Encoding` and the response is not
already encoded. Compressible responses get `Vary: Accept-Encoding`, and
strong `ETag`s become weak on compressed responses. Compression streams in
8 KiB chunks with a 256 KiB brotli window, so memory per response stays
small for large files too. `HEAD`, `204`, `206`, `304` and
`Cache-Control: no-transform` responses are left alone.

## `[[stream]]`: TCP and UDP

Forwards raw TCP connections or UDP datagrams, like nginx's `stream`
block, for databases, game servers, DNS, SSH and so on:

```toml
[[stream]]
listen = "0.0.0.0:5432"
upstreams = ["10.0.0.5:5432", "10.0.0.6:5432"]
access = ["allow 10.0.0.0/8", "deny all"]

[[stream]]
listen = "0.0.0.0:53"
protocol = "udp"
upstreams = ["127.0.0.1:5353"]
```

| Key | Default | Description |
|---|---|---|
| `listen` | required | Address to listen on. |
| `protocol` | `"tcp"` | `tcp` or `udp`. |
| `upstreams` | required | `host:port` list, used in turn (round robin). |
| `connect_timeout_secs` | `10` | TCP: time to connect to an upstream before trying the next. |
| `idle_timeout_secs` | `600` (TCP), `60` (UDP) | Close a connection / forget a UDP session after this long without traffic. |
| `access` | none | `allow` / `deny` rules, as for [routes](#ip-access-rules). |
| `max_connections` | `1024` | TCP: open connections; new ones beyond this are closed right away. |
| `max_sessions` | `1024` | UDP: concurrent client sessions; datagrams from new clients beyond this are dropped. |
| `max_datagram_bytes` | `4096` | UDP: largest reply from the upstream; longer replies are truncated. Raise it for protocols with big datagrams. |

- TCP: when an upstream refuses or times out, the next one is tried. Bytes
  are copied both ways; each side's close is passed on. One line per
  closed connection goes to the access log with the bytes sent and
  received.
- UDP: each client address gets its own upstream socket (a session), so
  replies go back to the right client. Sessions end after
  `idle_timeout_secs`.
- Denied TCP clients are disconnected right away; denied UDP datagrams are
  dropped.
- Streams are set up at startup: changing `[[stream]]` needs a restart (a
  reload that changes them is refused). Host names in `upstreams` are
  resolved per TCP connection; UDP upstreams are resolved once at
  startup.
- Memory: about 32 KiB per open TCP connection and `max_datagram_bytes`
  per UDP session, so the limits above bound what a stream can use.
- No TLS termination or PROXY protocol for streams yet.

## `[metrics]`

```toml
[metrics]
listen = "127.0.0.1:9090"
path = "/metrics"
```

| Key | Default | Description |
|---|---|---|
| `listen` | `"127.0.0.1:9090"` | Address of the metrics listener. It has no authentication: keep it on loopback or a private network. |
| `path` | `"/metrics"` | Path of the endpoint. |

Without a `[metrics]` section there is no metrics listener. The list of
metrics is in [Operations](operations.md#metrics).

## `[tls]`

```toml
[tls]
listen = "0.0.0.0:443"
http2 = true
http2_max_concurrent_streams = 100
handshake_timeout_secs = 10

[tls.acme]                 # only for automatic certificates
agree_tos = true
email = "admin@example.com"

[[tls.cert]]
domains = ["example.com", "www.example.com"]
acme = true
default = true

[[tls.cert]]
domains = ["*.apps.example.com"]
cert = "/etc/ngirx/apps/fullchain.pem"
key = "/etc/ngirx/apps/privkey.pem"
```

| Key | Default | Description |
|---|---|---|
| `listen` | required | Address of the HTTPS listener. |
| `http2` | `true` | Offer HTTP/2 via ALPN. |
| `http2_max_concurrent_streams` | `100` | Parallel requests per HTTP/2 connection. Lower means less memory per client. |
| `handshake_timeout_secs` | `10` | Close connections that do not finish the TLS handshake in time. |
| `redirect_http` | `false` | Answer every plain HTTP request with `301` to the same URL on HTTPS. Requests under `/.well-known/acme-challenge/` are not redirected: NgirX answers its own ACME challenges, and others go to the routes as usual (e.g. a `root` route for certbot's webroot). |
| `redirect_port` | port of `listen` | HTTPS port used in `redirect_http` URLs, for port mapping (Docker `-p 443:8443`). |

| `[[tls.cert]]` key | Default | Description |
|---|---|---|
| `domains` | required | Names this certificate is used for: exact or `*.suffix`. A name may appear in one certificate only. |
| `cert` | | PEM certificate chain, leaf first. Required unless `acme = true`. |
| `key` | | PEM private key (PKCS#8, PKCS#1 or SEC1). Required unless `acme = true`. |
| `acme` | `false` | Obtain and renew this certificate automatically. |
| `default` | `false` | Use for clients whose SNI name matches nothing (at most one). The first certificate is the default otherwise. |

| `[tls.acme]` key | Default | Description |
|---|---|---|
| `agree_tos` | required, must be `true` | Accept the CA's terms of service. |
| `email` | none | Contact address for expiry and policy mails. Recommended. |
| `directory` | `"letsencrypt"` | `letsencrypt`, `letsencrypt-staging`, or the directory URL of another ACME CA. |
| `cache_dir` | `"/var/lib/ngirx/acme"` | Account key and issued certificates. Must be writable and kept across restarts. |

How certificates are chosen and how ACME works is described in
[HTTPS and certificates](tls.md).

## What a reload changes

`SIGHUP` re-reads the file (see [Operations](operations.md#reloading-the-config)).

| Applied on reload | Needs a restart |
|---|---|
| `[[route]]` (all keys), `include` and the included files | `server.listen`, `tls.listen`, `metrics.listen`, adding or removing `[tls]` / `[metrics]`, any `[[stream]]` change (a reload that changes these is refused) |
| `[compression]` | `server.workers`, `server.h2c`, `server.shutdown_timeout_secs`, `server.header_read_timeout_secs` |
| `log.access_log` | `log.level`, `log.format` |
| `[[tls.cert]]`, `[tls.acme]` | `tls.http2_max_concurrent_streams` |
| `tls.http2`, `tls.handshake_timeout_secs`, `tls.redirect_http`, `tls.redirect_port` | |
