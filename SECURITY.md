# Security policy

## Supported versions

NgirX is before 1.0. Security fixes go into the latest release only; please
upgrade to it before reporting.

## Reporting a vulnerability

Please do **not** open a public issue. Report it privately through GitHub's
[private vulnerability reporting](https://github.com/lqviet45/ngirx/security/advisories/new).

Include the NgirX version (`ngirx --version`), the relevant part of your
config, and the steps or requests that trigger the problem. We aim to answer
within a week. Once a fix is released, the advisory is published
with credit to you unless you prefer otherwise.

Things that are in scope: request smuggling, header or path handling that
lets a client reach files or upstreams it should not, TLS issues, crashes or
unbounded memory use triggered by a remote client, and anything that
bypasses rate limiting. Running NgirX with a config that exposes the
metrics listener publicly is not a vulnerability; see the
[deployment guide](docs/deployment.md).
