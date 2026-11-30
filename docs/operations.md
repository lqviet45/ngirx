# Operations

Day-to-day running of NgirX: signals, config reloads, logs, metrics and
upgrades.

- [Command line](#command-line)
- [Signals](#signals)
- [Reloading the config](#reloading-the-config)
- [Logs](#logs)
- [Metrics](#metrics)
- [Upgrading](#upgrading)
- [Tuning](#tuning)

## Command line

```text
ngirx [--config <FILE>] [run]     start the server (default)
ngirx [--config <FILE>] check     validate the config, load certificates, exit
ngirx --version
```

| Option / variable | Default | Description |
|---|---|---|
| `-c`, `--config` / `NGIRX_CONFIG` | `ngirx.toml` | Config file |
| `RUST_LOG` | | Overrides `log.level` |

`check` exits with status 1 and a message naming the problem when the
config is invalid, so it fits in scripts and `ExecStartPre=`.

## Signals

| Signal | Effect |
|---|---|
| `SIGTERM`, `SIGINT` (Ctrl-C) | Graceful shutdown: stop accepting, let requests in flight finish for up to `server.shutdown_timeout_secs`, then exit. |
| `SIGHUP` | Reload the config file. |

## Reloading the config

```sh
ngirx --config /etc/ngirx/ngirx.toml check && systemctl reload ngirx
# without systemd:  kill -HUP "$(pidof ngirx)"
# Docker:           docker kill -s HUP <container>
```

On `SIGHUP`, NgirX re-reads the file, validates it, loads every certificate
and only then swaps the new routes and certificates in:

- New requests, including the next request on an already open keep-alive
  connection, use the new config. Requests in flight finish with the old
  one. No connection is dropped.
- If anything is wrong (bad TOML, unknown key, missing certificate, key
  that does not match) the error is logged and the running config stays.
  The `ngirx_config_reloads_total{result="error"}` counter goes up.
- Listen addresses cannot change on reload; such a reload is refused.
  Some other settings are only read at startup. The full list is in
  [What a reload changes](configuration.md#what-a-reload-changes).
- Load balancer health state and rate limit buckets start fresh.

## Logs

NgirX logs to standard output: one line per event, as text or JSON
(`log.format`). Under systemd they go to the journal:

```sh
journalctl -u ngirx -f                       # follow
journalctl -u ngirx -p warning --since today # warnings and errors only
```

Useful targets for `log.level` / `RUST_LOG`:

| Target | What |
|---|---|
| `ngirx::access` | One event per request (turn off with `log.access_log = false`) |
| `ngirx_core::server` | Connections, proxy errors, reloads, shutdown |
| `ngirx_core::upstream` | Upstreams going down and up |
| `ngirx_tls::acme` | Certificate orders and renewals |

For example `level = "warn,ngirx::access=info,ngirx_tls::acme=info"` keeps
access logs and ACME progress but drops other info lines.

With `format = "json"`, each line is a flat JSON object, ready for Loki,
Vector, Fluent Bit or Elasticsearch:

```json
{"timestamp":"2026-11-30T08:50:31.923210Z","level":"INFO","remote":"172.17.0.1:49702","method":"GET","proto":"HTTP/1.1","scheme":"http","host":"example.com","path":"/","status":200,"bytes":679,"latency_us":318,"route":"*/","upstream":"-","user_agent":"curl/8.5.0","target":"ngirx::access"}
```

## Metrics

Add a `[metrics]` section to serve Prometheus metrics on a separate
listener (default `127.0.0.1:9090`, path `/metrics`). It has no
authentication, so keep it on loopback or a private network.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: ngirx
    static_configs:
      - targets: ["127.0.0.1:9090"]
```

| Metric | Type | Labels |
|---|---|---|
| `ngirx_http_requests_total` | counter | `route`, `code` (`2xx`, `4xx`...) |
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
| `ngirx_build_info` | gauge | `version` |
| `ngirx_start_time_seconds` | gauge | |
| `process_resident_memory_bytes`, `process_virtual_memory_bytes`, `process_open_fds` | gauge | (Linux only) |

`route` is the route label, `host/path` with `*` for any host. Requests
that match no route use `route="-"`. Route counters continue across
reloads; upstream counters restart with the new config.

Some useful queries and alerts:

```yaml
# Error rate per route
sum by (route) (rate(ngirx_http_requests_total{code="5xx"}[5m]))
  / sum by (route) (rate(ngirx_http_requests_total[5m]))

# p95 latency per route
histogram_quantile(0.95, sum by (route, le) (rate(ngirx_http_request_duration_seconds_bucket[5m])))

# alerts.yml
groups:
  - name: ngirx
    rules:
      - alert: NgirxUpstreamDown
        expr: ngirx_upstream_up == 0
        for: 2m
      - alert: NgirxReloadFailed
        expr: increase(ngirx_config_reloads_total{result="error"}[10m]) > 0
```

## Upgrading

NgirX is a single binary, so upgrading is replacing it and restarting:

```sh
sudo install -m 0755 ngirx-<version>-<target>/ngirx /usr/local/bin/ngirx
ngirx --config /etc/ngirx/ngirx.toml check
sudo systemctl restart ngirx
```

A restart closes the listeners for a moment (usually well under a second)
and waits for requests in flight. Read the [changelog](../CHANGELOG.md)
first: before 1.0, a minor version may change the config format, and such
changes are listed there.

With Docker, pull the new tag and recreate the container
(`docker compose pull && docker compose up -d`).

## Tuning

NgirX needs little tuning; the defaults suit a small VPS.

- **`server.workers`**: `0` uses every core. On a shared 1-2 vCPU machine,
  `1` or `2` leaves room for your apps.
- **File descriptors**: each client connection and each upstream
  connection uses one. The systemd unit sets `LimitNOFILE=65536`; raise it
  if `process_open_fds` gets close.
- **`tls.http2_max_concurrent_streams`**: lower it to bound memory per
  HTTP/2 client.
- **Compression**: `brotli_quality` above 5 costs a lot of CPU for small
  gains on dynamic responses. Pre-compressed static assets are not served
  yet.
- **Timeouts**: lower `server.header_read_timeout_secs` (e.g. 10) on
  public servers to shed slow clients sooner.
