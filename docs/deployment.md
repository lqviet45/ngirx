# Deployment

This guide puts NgirX in front of your apps on a Linux server, with
systemd or with Docker, and covers the firewall and security settings
worth getting right.

- [systemd](#systemd)
- [Docker](#docker)
- [Firewall and exposure](#firewall-and-exposure)
- [Behind a CDN or another proxy](#behind-a-cdn-or-another-proxy)
- [Checklist](#checklist)

## systemd

### 1. Install the binary

Download a release as described in
[Getting started](getting-started.md#release-binary-linux-macos), then:

```sh
sudo install -m 0755 ngirx-<version>-<target>/ngirx /usr/local/bin/ngirx
sudo install -D -m 0644 ngirx-<version>-<target>/ngirx.toml /etc/ngirx/ngirx.toml
sudo install -m 0644 ngirx-<version>-<target>/ngirx.service /etc/systemd/system/ngirx.service
```

### 2. Write the config

Edit `/etc/ngirx/ngirx.toml`. A typical single-server setup with automatic
HTTPS:

```toml
[server]
listen = "0.0.0.0:80"
workers = 2

[log]
format = "json"

[metrics]
listen = "127.0.0.1:9090"

[tls]
listen = "0.0.0.0:443"

[tls.acme]
agree_tos = true
email = "admin@example.com"
directory = "letsencrypt-staging"   # switch to "letsencrypt" once it works

[[tls.cert]]
domains = ["example.com", "www.example.com", "api.example.com"]
acme = true
default = true

[compression]
enabled = true

[[route]]
host = "api.example.com"
proxy = "http://127.0.0.1:3000"

[[route]]
host = "example.com"
root = "/var/www/example.com"

[[route]]
host = "www.example.com"
root = "/var/www/example.com"
```

```sh
ngirx --config /etc/ngirx/ngirx.toml check
```

### 3. Start it

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now ngirx
systemctl status ngirx
journalctl -u ngirx -f
```

### What the unit does

[`contrib/systemd/ngirx.service`](../contrib/systemd/ngirx.service):

- Runs `ngirx check` before every start, so a broken config fails fast
  with a clear message in `systemctl status`.
- Runs as a throwaway unprivileged user (`DynamicUser=yes`) that may bind
  ports 80 and 443 (`CAP_NET_BIND_SERVICE`) and nothing else.
- Gives it a private, persistent `/var/lib/ngirx` (`StateDirectory=`), the
  default home of ACME certificates. Everything else is read-only to the
  process.
- `systemctl reload ngirx` sends `SIGHUP` (config reload without dropping
  connections); `systemctl stop` sends `SIGTERM` (graceful shutdown).
- Restarts on failure and raises the file descriptor limit to 65536.

Things you may need to adjust:

- **Static files** must be readable by any user (`chmod -R o+rX
  /var/www/example.com`), because the service user is created on the fly.
- **Certificates from files**: certbot's keys are readable by root only.
  Use ACME instead, or create a group, give it read access to the key
  files, and add `SupplementaryGroups=<group>` to the unit (with
  `systemctl edit ngirx`).
- **A fixed user**: replace `DynamicUser=yes` with `User=ngirx` and
  `Group=ngirx` after creating that system user.

## Docker

The image `ghcr.io/lqviet45/ngirx` is built for `linux/amd64` and
`linux/arm64`. Tags: the version (`0.4.0`), the minor series (`0.4`) and
`latest`.

- Based on distroless `static`: the NgirX binary, CA certificates and
  nothing else (no shell).
- Runs as user `65532` (non-root), so it listens on `8080` (HTTP) and
  `8443` (HTTPS) inside the container. Map host ports `80`/`443` to them.
- Reads `/etc/ngirx/ngirx.toml` (`NGIRX_CONFIG`). The built-in config
  serves a welcome page from `/var/www/html`.
- `/var/lib/ngirx` is a volume for ACME certificates (`cache_dir`
  default).

```sh
docker run -d --name ngirx --restart unless-stopped \
  -p 80:8080 -p 443:8443 \
  -v "$PWD/ngirx.toml:/etc/ngirx/ngirx.toml:ro" \
  -v ngirx-data:/var/lib/ngirx \
  ghcr.io/lqviet45/ngirx:0.3

docker kill -s HUP ngirx      # reload the config
docker logs -f ngirx
```

In the config, listen on the container ports:

```toml
[server]
listen = "0.0.0.0:8080"

[tls]
listen = "0.0.0.0:8443"
```

ACME works behind the port mapping, since the CA connects to port 80 on
the host, which Docker forwards to 8080.

### Docker Compose

[`examples/docker-compose.yml`](../examples/docker-compose.yml) runs NgirX
with automatic HTTPS in front of an app container, using
[`examples/docker-ngirx.toml`](../examples/docker-ngirx.toml). Upstreams
are reached by service name (`proxy = "http://app:80"`), so the app does
not need to publish any port.

```sh
docker compose -f examples/docker-compose.yml up -d
docker compose -f examples/docker-compose.yml kill -s HUP ngirx
```

When the config file is bind-mounted, editors that replace the file
instead of writing into it leave the container with the old file. If a
reload does not pick up a change, restart the container.

### Building the image yourself

```sh
docker build -t ngirx .
```

The [`Dockerfile`](../Dockerfile) builds a static binary on Alpine and
copies it into the distroless image. It builds for the machine's own
architecture.

## Firewall and exposure

Only the HTTP and HTTPS ports need to be public:

```sh
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
```

- Keep apps behind NgirX on `127.0.0.1` (or a private network / Docker
  network), so they cannot be reached directly.
- Keep `[metrics]` on `127.0.0.1` or a private address. It has no
  authentication.
- Docker publishes ports past `ufw` rules. Publish only `80` and `443`, or
  bind other ports to loopback (`-p 127.0.0.1:9090:9090`).

## Behind a CDN or another proxy

If NgirX sits behind Cloudflare, a cloud load balancer or another proxy:

- Every request comes from the proxy's addresses. Per-client rate limits
  then apply to the proxy as a whole, and `ip_hash` sends everything to
  one upstream. Trusting `X-Forwarded-For` from known proxies is planned;
  until then, prefer limits on the CDN.
- NgirX appends the address it sees to `X-Forwarded-For`, so upstreams
  still get the full chain.
- With Cloudflare, use "Full (strict)" TLS mode with a real certificate
  on NgirX. HTTP-01 challenges pass through Cloudflare's proxy as long as
  it does not redirect `/.well-known/acme-challenge/` to HTTPS.

## Checklist

- [ ] `ngirx check` passes.
- [ ] Apps listen on loopback or a private network only.
- [ ] Ports 80 and 443 are open; nothing else is public.
- [ ] ACME tested with `letsencrypt-staging`, then switched to
      `letsencrypt`.
- [ ] `/var/lib/ngirx` (or the Docker volume) is backed up or at least
      persistent.
- [ ] Metrics are scraped, with an alert on `ngirx_upstream_up == 0`.
- [ ] Logs are collected (journald, or a shipper reading JSON).
