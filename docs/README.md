# NgirX documentation

1. [Getting started](getting-started.md): install, first config, first
   requests.
2. [Configuration reference](configuration.md): every section and option,
   with defaults. Routing, proxying, load balancing, rate limiting, static
   files, compression, WebSocket.
3. [HTTPS and certificates](tls.md): certificate files, automatic
   certificates with Let's Encrypt, SNI, HTTP/2.
4. [Deployment](deployment.md): systemd, Docker and Docker Compose,
   firewall, running behind a CDN.
5. [Operations](operations.md): signals, config reload, logs, Prometheus
   metrics, upgrades, tuning.
6. [Coming from nginx](migrating-from-nginx.md): nginx blocks and their
   NgirX equivalent.

Examples:

- [`examples/ngirx.toml`](../examples/ngirx.toml): every feature, commented.
- [`examples/docker-compose.yml`](../examples/docker-compose.yml): NgirX
  with automatic HTTPS in front of an app container.
- [`contrib/systemd/ngirx.service`](../contrib/systemd/ngirx.service):
  hardened systemd unit.
