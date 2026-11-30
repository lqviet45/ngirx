# syntax=docker/dockerfile:1

# Multi-stage build for a small, non-root NgirX image.
#
#   docker build -t ngirx .
#
# The binary is built as a static musl executable on Alpine, then copied
# into a distroless base that only contains CA certificates (needed for
# ACME), /etc/passwd and tzdata. The image builds natively for the
# platform it runs on; CI builds amd64 and arm64 on matching runners.

ARG RUST_VERSION=1.97

FROM rust:${RUST_VERSION}-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p ngirx \
 && cp target/release/ngirx /ngirx \
 && /ngirx --version

# Directories the non-root user (65532) must be able to write or read.
RUN mkdir -p /out/var/lib/ngirx/acme /out/etc/ngirx /out/var/www/html \
 && cp docker/ngirx.toml /out/etc/ngirx/ngirx.toml \
 && cp docker/index.html /out/var/www/html/index.html

FROM gcr.io/distroless/static-debian12:nonroot

LABEL org.opencontainers.image.title="NgirX" \
      org.opencontainers.image.description="A small, resource-friendly reverse proxy and static file server" \
      org.opencontainers.image.source="https://github.com/lqviet45/ngirx" \
      org.opencontainers.image.licenses="MIT OR Apache-2.0"

COPY --from=build /ngirx /usr/local/bin/ngirx
COPY --from=build --chown=65532:65532 /out/ /

ENV NGIRX_CONFIG=/etc/ngirx/ngirx.toml
USER 65532:65532
# 8080: HTTP, 8443: HTTPS (when [tls] is configured), 9090: metrics.
EXPOSE 8080 8443 9090
VOLUME ["/var/lib/ngirx"]

ENTRYPOINT ["/usr/local/bin/ngirx"]
CMD ["run"]
