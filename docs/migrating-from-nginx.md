# Coming from nginx

NgirX covers the common reverse proxy and static site setups with a much
smaller config. This page maps typical nginx blocks to NgirX routes. Not
everything has an equivalent; see [What is missing](#what-is-missing).

## Concepts

| nginx | NgirX |
|---|---|
| `server { listen 80; server_name ... }` | `[server] listen` plus `host` on each route |
| `server { listen 443 ssl; ... }` | `[tls] listen` plus `[[tls.cert]]`; the same routes serve both listeners |
| `location /prefix { ... }` | `[[route]] path = "/prefix"` (longest prefix wins, matched on whole segments) |
| `proxy_pass http://app;` | `proxy = "http://app"` |
| `proxy_pass https://127.0.0.1:9443; proxy_ssl_verify off;` | `proxy = "https://127.0.0.1:9443"`, `upstream_tls_verify = false` |
| `location ~ ^/(a\|b)(/\|$) { ... }` | one `[[route]]` per prefix: `path = "/a"`, `path = "/b"` |
| `proxy_set_header X-Real-IP $remote_addr;` | `request_headers = { "X-Real-IP" = "$remote_addr" }` |
| `proxy_set_header X-Forwarded-For $remote_addr;` (overwrite) | `request_headers = { "X-Forwarded-For" = "$remote_addr" }` |
| `add_header X-Frame-Options DENY always;` | `response_headers = { "X-Frame-Options" = "DENY" }` |
| `client_max_body_size 6m;` | `max_body_kb = 6144` |
| `try_files $uri /index.html;` | `fallback = "/index.html"` on a `root` route |
| `return 404;` | `status = 404` |
| `upstream app { server a; server b; }` | `upstreams = ["http://a", "http://b"]` |
| `root /var/www;` / `index index.html;` | `root = "/var/www"` / `index = "index.html"` |
| `include sites-enabled/*;` | `include = ["sites/*.toml"]` (routes only, see [include](configuration.md#splitting-the-config-include)) |
| `return 301 https://$host$request_uri;` | `redirect = "https://$host$request_uri"` on a route, or `[tls] redirect_http = true` |
| `rewrite ^/old/(.*)$ /new/$1;` | `[[route.rewrite]] match = "^/old/(.*)$"`, `to = "/new/$1"` (add `redirect = 301` for `permanent`) |
| `auth_basic "Admin"; auth_basic_user_file f;` | `[route.basic_auth] realm = "Admin"`, `htpasswd = "f"` (bcrypt hashes only) |
| `allow 10.0.0.0/8; deny all;` | `access = ["allow 10.0.0.0/8", "deny all"]` |
| `proxy_cache zone; proxy_cache_valid 200 1m;` | `[route.cache] ttl_secs = 60` (in memory) |
| `stream { server { listen 5432; proxy_pass db; } }` | `[[stream]] listen = "0.0.0.0:5432"`, `upstreams = ["db:5432"]` (`protocol = "udp"` for UDP) |
| `grpc_pass grpc://127.0.0.1:50051;` | `proxy = "http://127.0.0.1:50051"`, `upstream_http2 = true` |
| `nginx -t` | `ngirx check` |
| `nginx -s reload` | `systemctl reload ngirx` or `kill -HUP` |
| `access_log` / `error_log` | stdout, `[log] format = "text"` or `"json"` |

## Examples

### Virtual host proxied to an app

```nginx
server {
    listen 80;
    server_name app.example.com;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 30s;
    }
}
```

```toml
[[route]]
host = "app.example.com"
proxy = "http://127.0.0.1:3000"
preserve_host = true      # proxy_set_header Host $host
timeout_secs = 30
```

`X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are always
set.

### Prefix with a trailing slash in `proxy_pass`

```nginx
location /api/ {
    proxy_pass http://127.0.0.1:3000/;
}
```

```toml
[[route]]
path = "/api"
proxy = "http://127.0.0.1:3000"
strip_prefix = true       # /api/users -> /users
```

### WebSocket

```nginx
location /ws {
    proxy_pass http://127.0.0.1:5000;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
}
```

```toml
[[route]]
path = "/ws"
proxy = "http://127.0.0.1:5000"
```

Upgrades are handled automatically.

### Load balancing

```nginx
upstream api {
    least_conn;
    server 10.0.0.11:3000 max_fails=3 fail_timeout=10s;
    server 10.0.0.12:3000 max_fails=3 fail_timeout=10s;
}
server {
    location / { proxy_pass http://api; proxy_next_upstream error timeout; }
}
```

```toml
[[route]]
upstreams = ["http://10.0.0.11:3000", "http://10.0.0.12:3000"]
balance = "least_conn"
max_fails = 3
fail_timeout_secs = 10
```

Bodyless `GET`, `HEAD` and `OPTIONS` requests are retried once on another
upstream when the connection fails. Active health checks
(`[route.health_check]`) are built in.

### Static site with an SPA fallback

```nginx
server {
    listen 80;
    server_name example.com;
    root /var/www/example.com;
    index index.html;
    gzip on;
}
```

```toml
[compression]
enabled = true

[[route]]
host = "example.com"
root = "/var/www/example.com"
```

For a single-page app (`try_files $uri /index.html`), add
`fallback = "/index.html"` to the route: paths that are not files get
`index.html`.

### HTTPS with certbot

```nginx
server {
    listen 443 ssl http2;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    ...
}
```

```toml
[tls]
listen = "0.0.0.0:443"

[[tls.cert]]
domains = ["example.com"]
cert = "/etc/letsencrypt/live/example.com/fullchain.pem"
key = "/etc/letsencrypt/live/example.com/privkey.pem"
```

Or drop certbot and let NgirX get the certificate itself:

```toml
[tls.acme]
agree_tos = true
email = "admin@example.com"

[[tls.cert]]
domains = ["example.com"]
acme = true
```

See [HTTPS and certificates](tls.md).

### Rate limiting

```nginx
limit_req_zone $binary_remote_addr zone=login:10m rate=1r/s;
location /login {
    limit_req zone=login burst=5 nodelay;
    proxy_pass http://127.0.0.1:3000;
}
```

```toml
[[route]]
path = "/login"
proxy = "http://127.0.0.1:3000"

[route.rate_limit]
requests_per_second = 1
burst = 5
```

Refused requests get `429` (nginx defaults to `503`) with `Retry-After`.

## Switching over

1. Write the NgirX config next to the nginx one and run `ngirx check`.
2. Start NgirX on spare ports (e.g. `listen = "127.0.0.1:8080"`) and test
   with `curl -H 'Host: example.com' http://127.0.0.1:8080/`.
3. Stop nginx, change the listen addresses to `:80` / `:443`, start NgirX.
   Keep the nginx config around to roll back.

## What is missing

Not supported yet (some are on the [roadmap](../README.md#roadmap)):

- HTTP/2 over TLS to upstreams (`grpcs://`)
- Regex locations (`location ~ ...`; use prefix routes plus `[[route.rewrite]]`), `return` with a body
- `try_files` beyond a single fallback file, custom error pages, range requests, `ETag` for static files
- Headers from other request headers (`$http_*` variables), `proxy_buffer_*` tuning (not needed: responses are streamed, and upstream response headers up to about 400 KB are accepted)
- On-disk caching, cache purging and `proxy_cache_use_stale`
- TLS termination and PROXY protocol for `stream`, FastCGI / PHP
