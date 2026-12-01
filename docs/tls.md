# HTTPS and certificates

NgirX terminates TLS with [rustls](https://github.com/rustls/rustls)
(TLS 1.2 and 1.3 only). HTTPS runs on its own listener next to the plain
HTTP one, and both serve the same routes. Certificates come from files
(certbot, your CA, a self-signed one) or are obtained automatically over
ACME.

- [Certificates from files](#certificates-from-files)
- [Automatic certificates (ACME)](#automatic-certificates-acme)
- [Choosing a certificate (SNI)](#choosing-a-certificate-sni)
- [HTTP/2](#http2)
- [Redirecting HTTP to HTTPS](#redirecting-http-to-https)
- [Troubleshooting](#troubleshooting)

## Certificates from files

```toml
[server]
listen = "0.0.0.0:80"

[tls]
listen = "0.0.0.0:443"

[[tls.cert]]
domains = ["example.com", "www.example.com"]
cert = "/etc/letsencrypt/live/example.com/fullchain.pem"
key = "/etc/letsencrypt/live/example.com/privkey.pem"
default = true

[[tls.cert]]
domains = ["*.apps.example.com"]
cert = "/etc/ngirx/apps/fullchain.pem"
key = "/etc/ngirx/apps/privkey.pem"
```

- `cert` is a PEM chain with the server certificate first (`fullchain.pem`
  with certbot). `key` is a PEM private key in PKCS#8, PKCS#1 (RSA) or
  SEC1 (EC) form.
- `ngirx check` loads every pair and fails if a key does not belong to its
  certificate.
- Files are read at startup and on every reload. After renewing a
  certificate, reload NgirX (`systemctl reload ngirx`). With certbot this
  can be automated with a deploy hook:

  ```sh
  # /etc/letsencrypt/renewal-hooks/deploy/ngirx.sh  (chmod +x)
  #!/bin/sh
  systemctl reload ngirx
  ```

- The process must be able to read the key. The systemd unit in
  [`contrib/systemd`](../contrib/systemd/ngirx.service) runs as an
  unprivileged user, and certbot's keys are readable by root only; either
  use ACME below, or give a group read access to the key files and add
  that group with `SupplementaryGroups=` in the unit.

## Automatic certificates (ACME)

NgirX can get certificates from Let's Encrypt (or any ACME CA) by itself,
using the HTTP-01 challenge, and renew them in the background.

```toml
[server]
listen = "0.0.0.0:80"              # the CA connects here

[tls]
listen = "0.0.0.0:443"

[tls.acme]
agree_tos = true                   # accept the CA's terms of service
email = "admin@example.com"        # expiry and policy mails (recommended)
directory = "letsencrypt-staging"  # start here, then "letsencrypt"
cache_dir = "/var/lib/ngirx/acme"

[[tls.cert]]
domains = ["example.com", "www.example.com"]
acme = true
default = true
```

Before you start:

1. Every domain in an `acme = true` certificate must resolve (A / AAAA) to
   this server.
2. Port 80 from the internet must reach `server.listen`. The CA fetches
   `http://<domain>/.well-known/acme-challenge/<token>`; NgirX answers
   these before routing, on any host.
3. `cache_dir` must be writable by NgirX and survive restarts. It has one
   directory per CA (`letsencrypt`, `letsencrypt-staging`, or the host and
   path of a custom URL), holding the account key (`account.json`) and one
   directory per certificate, named after its first domain
   (`fullchain.pem`, `privkey.pem`; keys are mode 0600).

What happens:

- At startup, a certificate found in `cache_dir` is used right away.
  Otherwise HTTPS starts with a temporary self-signed certificate (browsers
  will warn) and the real one is swapped in as soon as it is issued,
  usually within a minute. No restart is needed.
- Certificates are renewed when less than a third of their lifetime is
  left: about 30 days before expiry for Let's Encrypt's 90-day
  certificates. NgirX checks twice a day; failed orders are retried with a
  back-off from one minute up to 6 hours.
- Progress and errors are logged on the `ngirx_tls::acme` target.

**Test with staging first.** Let's Encrypt limits how many certificates
and failed validations you may have per week. Run with
`directory = "letsencrypt-staging"` until the log shows the certificate was
issued, then switch to `letsencrypt` and reload. Staging and production
files are kept apart, so the switch starts with a fresh account and
certificate.

Limits of the current version:

- Only HTTP-01 is supported. Wildcard certificates need DNS-01, so use a
  certificate from a file for `*.example.com`.
- One NgirX instance should own a domain's certificate. Several instances
  behind a load balancer would each request their own.

Other ACME CAs work by setting `directory` to their directory URL, for
example a private [step-ca](https://smallstep.com/docs/step-ca/). CAs that
require external account binding (EAB), such as ZeroSSL, are not supported
yet.

## Choosing a certificate (SNI)

For each connection the certificate is chosen from the name the client
sends (SNI):

1. a certificate listing that exact name;
2. a wildcard one label deep: `*.apps.example.com` covers
   `a.apps.example.com` but not `a.b.apps.example.com` or
   `apps.example.com`;
3. the certificate with `default = true`, or the first one if none is
   marked. Clients that send no name (old clients, connections by IP) get
   this one too.

A name may appear in one certificate only. Certificate choice is separate
from routing: a request is routed by its `Host` header as usual.

## HTTP/2

With `http2 = true` (the default), NgirX offers `h2` and `http/1.1` with
ALPN and clients pick. HTTP/2 is only available over TLS (no cleartext
`h2c`). Each HTTP/2 connection may have up to
`http2_max_concurrent_streams` requests in flight (default 100).

Upstreams are always reached over HTTP/1.1. Proxied requests from HTTPS
clients carry `X-Forwarded-Proto: https`.

## Redirecting HTTP to HTTPS

Set `redirect_http = true` in `[tls]`:

```toml
[tls]
listen = "0.0.0.0:443"
redirect_http = true
```

Every request on the plain listener then gets a `301` to the same host,
path and query on HTTPS (with the port when `tls.listen` is not 443). If
clients reach HTTPS on a different port than NgirX listens on, for example
with Docker's `-p 443:8443`, set `redirect_port = 443`. ACME
HTTP-01 challenges are still answered on the plain listener, so automatic
certificates keep working. For a redirect of only some hosts, use a
[redirect route](configuration.md#rewrites-and-redirects) instead; note
that routes serve both listeners, so such a route must not redirect to
itself.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `ngirx check` says the key does not match | `cert` and `key` are from different pairs, or `cert` is the chain without the leaf. |
| Browser shows a self-signed certificate | ACME has not issued yet. Check the `ngirx_tls::acme` log lines; usually port 80 is not reachable or DNS points elsewhere. |
| `urn:ietf:params:acme:error:rateLimited` | Too many certificates or failures. Use staging, wait for the window in the error to pass. |
| `permission denied` on `cache_dir` | The service user cannot write it. With the systemd unit, use the default `/var/lib/ngirx/acme`. |
| Clients get the wrong certificate | They send no SNI or a name no certificate lists; they get the default one. |
