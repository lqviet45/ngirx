# Getting started

This guide installs NgirX, writes a first config, and puts an app and a
static site behind it. It takes about ten minutes.

## 1. Install

Pick one of the three ways below.

### Release binary (Linux, macOS)

Every release has prebuilt binaries. The Linux ones are fully static, so
they run on any distribution (glibc or musl, x86_64 or aarch64).

| Platform | Target |
|---|---|
| Linux x86_64 | `x86_64-unknown-linux-musl` |
| Linux ARM64 (Raspberry Pi 4/5, Graviton, Ampere) | `aarch64-unknown-linux-musl` |
| macOS Intel | `x86_64-apple-darwin` |
| macOS Apple Silicon | `aarch64-apple-darwin` |

```sh
VERSION=0.3.0
TARGET=x86_64-unknown-linux-musl
BASE=https://github.com/lqviet45/ngirx/releases/download/v$VERSION

curl -fLO "$BASE/ngirx-$VERSION-$TARGET.tar.gz"
curl -fLO "$BASE/SHA256SUMS"
sha256sum --ignore-missing -c SHA256SUMS     # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS

tar xzf "ngirx-$VERSION-$TARGET.tar.gz"
sudo install -m 0755 "ngirx-$VERSION-$TARGET/ngirx" /usr/local/bin/ngirx
ngirx --version
```

The archive also contains an example config (`ngirx.toml`) and a systemd
unit (`ngirx.service`); see the [deployment guide](deployment.md).

### Docker

```sh
docker run --rm -p 8080:8080 ghcr.io/lqviet45/ngirx:latest
```

Open <http://localhost:8080> and you should see the NgirX welcome page.
The image is multi-arch (amd64, arm64), runs as a non-root user and is
under 20 MB. See [Docker](deployment.md#docker) for mounting your own
config.

### From source

You need Rust 1.88 or newer (<https://rustup.rs>).

```sh
cargo install --locked --git https://github.com/lqviet45/ngirx ngirx
```

Or clone the repository and run `cargo build --release`; the binary is
`target/release/ngirx`.

## 2. Write a config

NgirX reads one TOML file. Create `ngirx.toml`:

```toml
[server]
listen = "0.0.0.0:8080"

# Requests under /api go to your app, without the /api prefix.
[[route]]
path = "/api"
proxy = "http://127.0.0.1:3000"
strip_prefix = true

# Everything else is a static site.
[[route]]
root = "./public"
```

and a page to serve:

```sh
mkdir -p public
echo '<h1>Hello from NgirX</h1>' > public/index.html
```

## 3. Check and run

```sh
ngirx --config ngirx.toml check
# ngirx.toml: OK (2 routes, 0 TLS certificates)

ngirx --config ngirx.toml
```

`check` validates the whole file and loads every certificate, and exits
with an error that names the bad key or route. Run it before every restart
or reload.

The config path can also come from the `NGIRX_CONFIG` environment variable;
without either, NgirX looks for `ngirx.toml` in the current directory.

## 4. Try it

```sh
curl -i http://127.0.0.1:8080/              # the static page
curl -i http://127.0.0.1:8080/api/users     # forwarded to 127.0.0.1:3000/users
```

If nothing listens on port 3000 you get `502 Bad Gateway`; that is the
proxy working. Every request is logged on standard output:

```text
INFO ngirx::access: remote=127.0.0.1:56208 method=GET proto=HTTP/1.1 scheme="http" host=127.0.0.1 path=/ status=200 bytes=26 latency_us=225 route=*/ upstream=- user_agent=curl/8.5.0
```

Stop the server with Ctrl-C. NgirX waits for requests in flight (up to
`server.shutdown_timeout_secs`) before it exits.

## Next steps

- [Configuration reference](configuration.md): every option, with defaults.
- [HTTPS and certificates](tls.md): HTTPS with your own certificates or
  automatic ones from Let's Encrypt.
- [Deployment](deployment.md): systemd, Docker, firewall and hardening.
- [Operations](operations.md): reloading the config, logs, metrics and
  upgrades.
- [Coming from nginx](migrating-from-nginx.md): common nginx blocks and
  their NgirX equivalent.
