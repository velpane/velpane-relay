# syntax=docker/dockerfile:1.7

# The Alpine toolchain image targets musl natively, so the release binary is statically linked
# and runs on the libc-free distroless "static" base.
FROM rust:1.97-alpine AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked --bin velpane-relay

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="velpane-relay" \
      org.opencontainers.image.description="Apache-2.0 Zero-Knowledge RFC 8656 TURN Relay" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/velpane/velpane-relay"

COPY --from=builder /src/target/release/velpane-relay /usr/local/bin/velpane-relay

USER nonroot:nonroot
EXPOSE 3478/udp 3478/tcp 443/tcp

ENTRYPOINT ["/usr/local/bin/velpane-relay"]
